"""Build signed and encrypted mail (PGP/MIME, RFC 3156) and send it via SMTP.

Every outgoing mail is signed with the user's own key. Encryption only uses recipient keys
that the keyring trusts or that Governikus has certified – otherwise a planted key with a
matching address could read the mail.
"""

from __future__ import annotations

import logging
import re
import secrets
import smtplib
import ssl
import time
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import SMTP as SMTP_POLICY
from email.utils import formataddr, formatdate, make_msgid, parseaddr

from .config import Config, GpgConfig
from .verify import Rejected, _gpg, _unescape, governikus_certified_uids

log = logging.getLogger(__name__)

_ADDRESS = re.compile(r"^[^@\s<>\"',;:\\]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
# Subject in the cleartext header of encrypted mail; the real one is in the encrypted part.
HIDDEN_SUBJECT = "..."


class SendError(Exception):
    """The mail was not sent."""


@dataclass
class RecipientKey:
    address: str
    fingerprint: str
    trust: str  # why the key was accepted


@dataclass
class Outgoing:
    raw: bytes
    sender: str
    recipients: list[str]
    message_id: str
    signing_key: str
    keys: list[RecipientKey] = field(default_factory=list)  # empty = signed only

    def summary(self) -> str:
        lines = [
            f"Recipients: {', '.join(self.recipients)}",
            f"Message-ID: {self.message_id}",
            f"Signed with {self.signing_key}",
        ]
        if self.keys:
            lines.append("Encrypted to:")
            lines += [f"  {k.address} → {k.fingerprint} ({k.trust})" for k in self.keys]
        else:
            lines.append("NOT encrypted (signed only)")
        return "\n".join(lines)


# ---------------------------------------------------------------------- addresses


def parse_addresses(values: list[str] | str | None, what: str) -> list[tuple[str, str]]:
    """Returns [(name, address)]; rejects anything that is not clearly a single address."""
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    result = []
    for value in values:
        if not isinstance(value, str) or any(c in value for c in "\r\n\0"):
            raise SendError(f"{what}: invalid address {value!r}")
        name, address = parseaddr(value.strip())
        if not _ADDRESS.match(address):
            raise SendError(f"{what}: invalid address {value!r}")
        result.append((name, address))
    return result


# --------------------------------------------------------------------------- keys


def _key_blocks(cfg: GpgConfig, pattern: str, secret: bool = False) -> list[dict]:
    proc = _gpg(cfg, [
        "--with-colons", "--fixed-list-mode",
        "--list-secret-keys" if secret else "--list-keys", pattern,
    ])
    keys: list[dict] = []
    current: dict | None = None
    for line in proc.stdout.decode("utf-8", "surrogateescape").splitlines():
        f = line.split(":")
        if f[0] in ("pub", "sec"):
            current = {
                "validity": f[1], "created": int(f[5] or 0), "caps": f[11],
                "fpr": None, "uids": [],
            }
            keys.append(current)
        elif current is None:
            continue
        elif f[0] == "fpr" and current["fpr"] is None:
            current["fpr"] = f[9].upper()
        elif f[0] == "uid":
            current["uids"].append((f[1], _unescape(f[9])))
    return [k for k in keys if k["fpr"]]


def _uid_matches(uid: str, address: str) -> bool:
    return parseaddr(uid)[1].lower() == address.lower() or uid.strip().lower() == address.lower()


def signing_key(cfg: GpgConfig, sender_address: str) -> str:
    """Fingerprint of the own key: configured, or the one matching the sender address."""
    pattern = cfg.signing_key or f"<{sender_address}>"
    usable = [
        k for k in _key_blocks(cfg, pattern, secret=True)
        if k["validity"] not in ("r", "e", "d", "i", "n") and "S" in k["caps"]
    ]
    if not usable:
        raise SendError(f"no usable private signing key for {pattern} in the keyring")
    if len(usable) > 1:
        raise SendError(
            f"several private keys match {pattern} – set [gpg] signing_key: "
            + ", ".join(k["fpr"] for k in usable)
        )
    return usable[0]["fpr"]


def recipient_key(cfg: GpgConfig, address: str, now: float | None = None) -> RecipientKey:
    """Finds the encryption key for an address and checks whether it can be trusted."""
    now = time.time() if now is None else now
    trusted: list[tuple[int, RecipientKey]] = []
    unverified: list[tuple[int, RecipientKey]] = []
    for key in _key_blocks(cfg, f"<{address}>"):
        if key["validity"] in ("r", "e", "d", "i", "n") or "E" not in key["caps"]:
            continue  # revoked, expired or without an encryption key
        uids = [(v, u) for v, u in key["uids"] if _uid_matches(u, address) and v not in ("r", "e", "n")]
        if not uids:
            continue
        if any(v in ("f", "u") for v, _ in uids):
            trusted.append((key["created"], RecipientKey(address, key["fpr"], "valid in the keyring")))
            continue
        try:
            certified = governikus_certified_uids(cfg, key["fpr"], now)
        except Rejected:
            certified = []
        if any(_uid_matches(u, address) for u in certified):
            trusted.append(
                (key["created"], RecipientKey(address, key["fpr"], "certified by Governikus"))
            )
        else:
            unverified.append((key["created"], RecipientKey(address, key["fpr"], "UNVERIFIED")))

    if trusted:
        return max(trusted, key=lambda t: t[0])[1]  # the newest one if there are several
    if not unverified:
        raise SendError(
            f"no encryption key for {address} in the keyring. Import the key "
            "(gpg --import / gpg --locate-keys) or explicitly send unencrypted."
        )
    if cfg.allow_unverified_recipient_keys and len(unverified) == 1:
        return unverified[0][1]
    found = ", ".join(k.fingerprint for _, k in unverified)
    raise SendError(
        f"key for {address} is not confirmed ({found}): neither valid in the keyring nor "
        "certified by Governikus. Compare the fingerprint with the recipient and then run "
        "`gpg --lsign-key <fingerprint>`."
    )


# --------------------------------------------------------------------------- MIME


def _inner_part(sender: str, to: list[str], cc: list[str], subject: str, body: str) -> bytes:
    """The signed or encrypted part: the text plus a protected copy of the headers."""
    part = EmailMessage(policy=SMTP_POLICY)
    part.set_content(body.replace("\r\n", "\n").replace("\r", "\n"), cte="quoted-printable")
    del part["MIME-Version"]
    part.set_param("protected-headers", "v1")
    part["From"] = sender
    part["To"] = ", ".join(to)
    if cc:
        part["Cc"] = ", ".join(cc)
    part["Subject"] = subject
    raw = part.as_bytes()
    # Lines starting with "From " tend to become ">From " in transit – that would break the signature.
    head, sep, text = raw.partition(b"\r\n\r\n")
    return head + sep + re.sub(rb"(?m)^From ", b"=46rom ", text)


def _gpg_or_fail(cfg: GpgConfig, args: list[str], data: bytes, what: str) -> bytes:
    try:
        # Generous timeout: the gpg-agent may ask for the passphrase via pinentry.
        proc = _gpg(cfg, ["--status-fd", "2", "--armor", *args], data=data, timeout=180)
    except Rejected as exc:
        raise SendError(f"{what} failed: {exc}") from exc
    if proc.returncode != 0 or not proc.stdout:
        errors = [
            line for line in proc.stderr.decode("utf-8", "replace").splitlines()
            if line.startswith("gpg:")
        ]
        raise SendError(f"{what} failed: {' / '.join(errors) or 'gpg produced no output'}")
    return proc.stdout.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def build(
    cfg: Config, to, subject: str, body: str, *, cc=None, encrypt: bool = True,
    now: float | None = None,
) -> Outgoing:
    """Builds the finished mail. Does not send anything."""
    if cfg.smtp is None:
        raise SendError("sending is not configured: the [smtp] section is missing from the configuration")
    if not isinstance(subject, str) or any(c in subject for c in "\r\n\0"):
        raise SendError("the subject must not contain line breaks")
    if not isinstance(body, str) or not body.strip():
        raise SendError("empty text")
    to_list, cc_list = parse_addresses(to, "to"), parse_addresses(cc, "cc")
    if not to_list:
        raise SendError("no recipient given")
    (sender_name, sender_addr), = parse_addresses(cfg.smtp.sender, "[smtp] from")
    sender = formataddr((sender_name, sender_addr))
    to_hdr = [formataddr(a) for a in to_list]
    cc_hdr = [formataddr(a) for a in cc_list]
    recipients = list(dict.fromkeys(addr for _, addr in to_list + cc_list))

    key = signing_key(cfg.gpg, sender_addr)
    inner = _inner_part(sender, to_hdr, cc_hdr, subject, body)
    boundary = "=-" + secrets.token_hex(16)

    keys: list[RecipientKey] = []
    if encrypt:
        keys = [recipient_key(cfg.gpg, addr, now) for addr in recipients]
        args = ["--local-user", key, "--digest-algo", "SHA256", "--trust-model", "always"]
        # Also to the own key, so that the copy in the sent folder stays readable.
        for fpr in dict.fromkeys([k.fingerprint for k in keys] + [key]):
            args += ["--recipient", fpr]
        armor = _gpg_or_fail(cfg.gpg, [*args, "--sign", "--encrypt"], inner, "encryption")
        content_type = (
            'multipart/encrypted; protocol="application/pgp-encrypted";\r\n'
            f' boundary="{boundary}"'
        )
        parts = [
            b"Content-Type: application/pgp-encrypted\r\n"
            b"Content-Description: PGP/MIME version identification\r\n\r\nVersion: 1\r\n",
            b'Content-Type: application/octet-stream; name="encrypted.asc"\r\n'
            b"Content-Description: OpenPGP encrypted message\r\n"
            b'Content-Disposition: inline; filename="encrypted.asc"\r\n\r\n' + armor,
        ]
    else:
        armor = _gpg_or_fail(
            cfg.gpg, ["--local-user", key, "--digest-algo", "SHA256", "--detach-sign"],
            inner, "signing",
        )
        content_type = (
            'multipart/signed; micalg=pgp-sha256;\r\n'
            f' protocol="application/pgp-signature"; boundary="{boundary}"'
        )
        parts = [
            inner,  # exactly these bytes are signed
            b'Content-Type: application/pgp-signature; name="signature.asc"\r\n'
            b"Content-Description: OpenPGP digital signature\r\n\r\n" + armor,
        ]

    head = EmailMessage(policy=SMTP_POLICY)
    head["From"] = sender
    head["To"] = ", ".join(to_hdr)
    if cc_hdr:
        head["Cc"] = ", ".join(cc_hdr)
    head["Subject"] = HIDDEN_SUBJECT if encrypt else subject
    head["Date"] = formatdate(now, localtime=True)
    message_id = make_msgid(domain=sender_addr.rpartition("@")[2])
    head["Message-ID"] = message_id
    head["MIME-Version"] = "1.0"
    raw = head.as_bytes().rstrip(b"\r\n") + b"\r\nContent-Type: " + content_type.encode() + b"\r\n\r\n"
    delim = b"--" + boundary.encode()
    for part in parts:
        # The line break after the part belongs to the boundary, not to the (signed) content.
        raw += delim + b"\r\n" + part + b"\r\n"
    raw += delim + b"--\r\n"
    return Outgoing(raw, sender_addr, recipients, message_id, key, keys)


# ----------------------------------------------------------------------- delivery


def deliver(cfg: Config, mail: Outgoing) -> str | None:
    """Sends via SMTP. Returns a note if storing the copy in the sent folder failed."""
    smtp_cfg = cfg.smtp
    assert smtp_cfg is not None
    context = ssl.create_default_context()
    try:
        if smtp_cfg.starttls:
            client = smtplib.SMTP(smtp_cfg.host, smtp_cfg.port, timeout=60)
            client.starttls(context=context)
        else:
            client = smtplib.SMTP_SSL(smtp_cfg.host, smtp_cfg.port, timeout=60, context=context)
        with client:
            client.login(smtp_cfg.username, smtp_cfg.password)
            refused = client.sendmail(mail.sender, mail.recipients, mail.raw)
    except (OSError, smtplib.SMTPException) as exc:
        raise SendError(f"SMTP delivery failed: {exc}") from exc
    if refused:
        raise SendError(f"recipients refused by the server: {', '.join(refused)}")
    log.info("sent to %s (%s)", ", ".join(mail.recipients), mail.message_id)

    if not smtp_cfg.sent_folder:
        return None
    try:
        from .watcher import connect

        imap = connect(cfg.imap)
        try:
            imap.append(smtp_cfg.sent_folder, mail.raw, flags=[b"\\Seen"])
        finally:
            imap.logout()
    except Exception as exc:  # the mail is out; the copy is only a convenience
        log.warning("copy to %s failed: %s", smtp_cfg.sent_folder, exc)
        return f"the copy could not be stored in folder {smtp_cfg.sent_folder!r}: {exc}"
    return None


def send(cfg: Config, to, subject: str, body: str, *, cc=None, encrypt: bool = True) -> str:
    mail = build(cfg, to, subject, body, cc=cc, encrypt=encrypt)
    warning = deliver(cfg, mail)
    return "Sent.\n" + mail.summary() + (f"\nNote: {warning}" if warning else "")
