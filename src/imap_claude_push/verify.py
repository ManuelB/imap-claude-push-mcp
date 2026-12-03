"""PGP/MIME-Signatur prüfen und Governikus-Beglaubigung des Absenderschlüssels kontrollieren.

Eine Mail wird nur akzeptiert, wenn

1. sie eine PGP/MIME-Signatur (multipart/signed, RFC 3156) trägt, die gpg als gültig bestätigt –
   oder verschlüsselt ist (multipart/encrypted) und nach dem Entschlüsseln eine solche trägt,
2. der signierende Schlüssel auf mindestens einer gültigen User-ID eine gültige, nicht
   widerrufene Beglaubigung des Governikus-Schlüssels (voller Fingerprint) besitzt,
3. der Schlüssel auf der Allowlist steht (außer allow_any_governikus_key),
4. die Signatur frisch genug ist (Schutz gegen Wiedereinspielen alter Mails).

Weitergegeben wird ausschließlich der signierte Teil der Mail. Die äußeren Header wie Subject
oder From sind nicht signiert und werden deshalb verworfen.
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path

from .config import GpgConfig


class Rejected(Exception):
    """Die Mail erfüllt die Kriterien nicht."""


@dataclass
class VerifiedMail:
    fingerprint: str  # Primärschlüssel des Absenders
    sender: str  # von Governikus beglaubigte User-ID
    signed_at: int  # Unix-Zeit der Signatur
    subject: str | None  # nur gesetzt, wenn der Betreff im signierten Teil steht
    text: str
    attachments: list[str]
    replay_key: str
    encrypted: bool = False  # kam als multipart/encrypted an


# --------------------------------------------------------------------------- MIME


def split_signed(raw: bytes) -> tuple[bytes, bytes]:
    """Liefert (signierte Bytes in kanonischer CRLF-Form, Signatur)."""
    head = email.message_from_bytes(raw, policy=email.policy.default)
    if head.get_content_type() != "multipart/signed":
        raise Rejected("keine PGP/MIME-Signatur (kein multipart/signed)")
    if (head.get_param("protocol") or "").lower() != "application/pgp-signature":
        raise Rejected("multipart/signed, aber nicht OpenPGP")
    boundary = head.get_boundary()
    if not boundary:
        raise Rejected("multipart/signed ohne boundary")

    # Die signierten Bytes müssen exakt erhalten bleiben, deshalb wird der Rohtext
    # selbst an der Boundary zerlegt statt den geparsten Baum neu zu serialisieren.
    m = re.search(rb"\r?\n\r?\n", raw)
    if not m:
        raise Rejected("Mail ohne Body")
    delim = b"--" + boundary.encode("utf-8", "surrogateescape")
    parts: list[bytes] = []
    cur: list[bytes] | None = None
    for line in raw[m.end():].splitlines(keepends=True):
        stripped = line.rstrip(b" \t\r\n")
        if stripped == delim:
            if cur is not None:
                parts.append(b"".join(cur))
            cur = []
        elif stripped == delim + b"--":
            if cur is not None:
                parts.append(b"".join(cur))
            cur = None
            break
        elif cur is not None:
            cur.append(line)
    if cur is not None or len(parts) != 2:
        raise Rejected("multipart/signed muss aus genau zwei Teilen bestehen")

    signed = parts[0]
    # Der Zeilenumbruch vor der Boundary gehört zur Boundary, nicht zum Inhalt.
    if signed.endswith(b"\r\n"):
        signed = signed[:-2]
    elif signed.endswith(b"\n"):
        signed = signed[:-1]
    signed = signed.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")

    sig_part = email.message_from_bytes(parts[1], policy=email.policy.default)
    if sig_part.get_content_type() != "application/pgp-signature":
        raise Rejected("zweiter Teil ist keine application/pgp-signature")
    signature = sig_part.get_payload(decode=True)
    if not signature:
        raise Rejected("leere Signatur")
    return signed, signature


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.chunks: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag in ("br", "p", "div", "tr", "li"):
            self.chunks.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.chunks.append(data)


def extract_content(signed: bytes) -> tuple[str | None, str, list[str]]:
    """Betreff (falls signiert), Text und Anhangsnamen aus dem signierten Teil."""
    msg = email.message_from_bytes(signed, policy=email.policy.default)
    subject = str(msg["Subject"]).strip() if msg["Subject"] else None
    text = ""
    body = msg.get_body(preferencelist=("plain", "html"))
    if body is not None:
        try:
            text = body.get_content()
        except (LookupError, ValueError):
            text = (body.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if body.get_content_type() == "text/html":
            parser = _TextExtractor()
            parser.feed(text)
            text = re.sub(r"\n\s*\n+", "\n\n", "".join(parser.chunks))
    attachments = []
    if msg.is_multipart():
        attachments = [p.get_filename() or p.get_content_type() for p in msg.iter_attachments()]
    return subject, text.replace("\r\n", "\n").strip(), attachments


# ---------------------------------------------------------------------------- gpg


def _gpg(
    cfg: GpgConfig, args: list[str], data: bytes | None = None, timeout: int = 60
) -> subprocess.CompletedProcess:
    cmd = [cfg.binary, "--batch", "--no-tty", "--no-auto-key-retrieve"]
    if cfg.homedir:
        cmd += ["--homedir", cfg.homedir]
    env = dict(os.environ, LC_ALL="C")
    try:
        return subprocess.run(
            cmd + args, input=data, capture_output=True, timeout=timeout, env=env
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Rejected(f"gpg konnte nicht ausgeführt werden: {exc}") from exc


_BAD_STATUS = {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY"}


def _status(proc: subprocess.CompletedProcess) -> list[list[str]]:
    return [
        line.split()[1:]
        for line in proc.stdout.decode("utf-8", "replace").splitlines()
        if line.startswith("[GNUPG:] ") and len(line.split()) > 1
    ]


def check_signature(cfg: GpgConfig, signed: bytes, signature: bytes) -> tuple[str, int]:
    """Prüft die abgetrennte Signatur. Liefert (Primär-Fingerprint, Signaturzeit)."""
    with tempfile.TemporaryDirectory(prefix="imap-claude-push-") as tmp:
        data_file, sig_file = Path(tmp, "data"), Path(tmp, "sig")
        data_file.write_bytes(signed)
        sig_file.write_bytes(signature)
        proc = _gpg(cfg, ["--status-fd", "1", "--verify", str(sig_file), str(data_file)])
    return _valid_signature(_status(proc), proc.returncode)


def _valid_signature(status: list[list[str]], returncode: int) -> tuple[str, int]:
    """Wertet die gpg-Statuszeilen aus. Liefert (Primär-Fingerprint, Signaturzeit)."""
    keywords = [s[0] for s in status]
    bad = _BAD_STATUS.intersection(keywords)
    if bad:
        raise Rejected(f"Signatur ungültig ({', '.join(sorted(bad))})")
    valid = [s for s in status if s[0] == "VALIDSIG"]
    if returncode != 0 or "GOODSIG" not in keywords or len(valid) != 1:
        raise Rejected("keine eindeutige gültige Signatur")
    args = valid[0][1:]
    if len(args) < 10:
        raise Rejected("unerwartete gpg-Ausgabe (VALIDSIG)")
    try:
        signed_at = int(args[2])
    except ValueError as exc:
        raise Rejected("unerwarteter Zeitstempel in der Signatur") from exc
    return args[9].upper(), signed_at


def split_encrypted(raw: bytes) -> bytes | None:
    """Liefert den OpenPGP-Chiffretext einer PGP/MIME-Mail, None bei unverschlüsselten Mails."""
    head = email.message_from_bytes(raw, policy=email.policy.default)
    if head.get_content_type() != "multipart/encrypted":
        return None
    if (head.get_param("protocol") or "").lower() != "application/pgp-encrypted":
        raise Rejected("multipart/encrypted, aber nicht OpenPGP")
    parts = list(head.iter_parts())
    if len(parts) != 2 or parts[0].get_content_type() != "application/pgp-encrypted":
        raise Rejected("multipart/encrypted muss aus Versions- und Datenteil bestehen")
    ciphertext = parts[1].get_payload(decode=True)
    if not ciphertext:
        raise Rejected("leerer verschlüsselter Teil")
    return ciphertext


def decrypt(cfg: GpgConfig, ciphertext: bytes) -> tuple[bytes, tuple[str, int] | None]:
    """Entschlüsselt. Liefert (Klartext, Signatur der OpenPGP-Nachricht oder None).

    Eine ungültige Signatur führt zur Ablehnung; None heißt, dass die OpenPGP-Nachricht
    selbst keine Signatur trägt (der Klartext kann dann noch multipart/signed sein).
    """
    with tempfile.TemporaryDirectory(prefix="imap-claude-push-") as tmp:
        in_file, out_file = Path(tmp, "in"), Path(tmp, "out")
        in_file.write_bytes(ciphertext)
        proc = _gpg(
            cfg, ["--status-fd", "1", "--output", str(out_file), "--decrypt", str(in_file)],
            timeout=120,
        )
        plaintext = out_file.read_bytes() if out_file.exists() else b""
    status = _status(proc)
    keywords = [s[0] for s in status]
    if "DECRYPTION_OKAY" not in keywords:
        reason = "kein passender privater Schlüssel" if "NO_SECKEY" in keywords else (
            proc.stderr.decode("utf-8", "replace").strip().splitlines() or ["unbekannter Fehler"]
        )[-1]
        raise Rejected(f"Entschlüsselung fehlgeschlagen: {reason}")
    signed = any(k in keywords for k in ("VALIDSIG", "GOODSIG", "NEWSIG")) or bool(
        _BAD_STATUS.intersection(keywords)
    )
    return plaintext, _valid_signature(status, proc.returncode) if signed else None


def _unescape(value: str) -> str:
    raw = re.sub(
        rb"\\x([0-9a-fA-F]{2})",
        lambda m: bytes([int(m.group(1), 16)]),
        value.encode("utf-8", "surrogateescape"),
    )
    return raw.decode("utf-8", "replace")


def governikus_certified_uids(cfg: GpgConfig, fingerprint: str, now: float) -> list[str]:
    """User-IDs des Schlüssels, die eine gültige Governikus-Beglaubigung tragen."""
    # --no-sig-cache erzwingt die kryptografische Prüfung und füllt Feld 13 mit dem
    # vollen Fingerprint des Schlüssels, mit dem die Beglaubigung tatsächlich geprüft wurde.
    proc = _gpg(
        cfg,
        ["--no-sig-cache", "--with-colons", "--fixed-list-mode", "--check-sigs", fingerprint],
    )
    if proc.returncode != 0:
        raise Rejected("Absenderschlüssel nicht im Keyring auffindbar")

    gov = cfg.governikus_fingerprint
    uids: list[dict] = []
    current: dict | None = None
    for line in proc.stdout.decode("utf-8", "surrogateescape").splitlines():
        f = line.split(":")
        kind = f[0]
        if kind == "uid":
            current = {"uid": _unescape(f[9]), "ok": f[1] not in ("r", "e", "n"), "sig": [], "rev": []}
            uids.append(current)
        elif kind in ("pub", "sub", "uat"):
            current = None  # Signaturen auf Schlüsseln/Foto-IDs zählen nicht
        elif kind in ("sig", "rev") and current is not None and len(f) > 12:
            if f[1] != "!" or f[12].upper() != gov or not f[5].isdigit():
                continue
            created = int(f[5])
            if kind == "rev":
                current["rev"].append(created)
            elif f[10][:2] in ("10", "11", "12", "13"):
                if f[6].isdigit() and int(f[6]) <= now:
                    continue  # Beglaubigung abgelaufen
                current["sig"].append(created)
    return [
        u["uid"]
        for u in uids
        if u["ok"] and u["sig"] and max(u["sig"]) > max(u["rev"], default=-1)
    ]


# ------------------------------------------------------------------------- gesamt


def verify_message(
    raw: bytes, cfg: GpgConfig, *, now: float | None = None, check_age: bool = True
) -> VerifiedMail:
    now = time.time() if now is None else now
    ciphertext = split_encrypted(raw)
    if ciphertext is None:
        signed, signature = split_signed(raw)
        fingerprint, signed_at = check_signature(cfg, signed, signature)
    else:
        if not cfg.decrypt:
            raise Rejected("verschlüsselte Mail, Entschlüsselung ist abgeschaltet")
        signed, result = decrypt(cfg, ciphertext)
        if result is None:
            # Erst signiert, dann verschlüsselt: der Klartext ist selbst multipart/signed.
            try:
                signed, signature = split_signed(signed)
            except Rejected as exc:
                raise Rejected(f"verschlüsselt, aber nicht signiert ({exc})") from exc
            result = check_signature(cfg, signed, signature)
        fingerprint, signed_at = result

    if fingerprint == cfg.governikus_fingerprint:
        raise Rejected("vom Governikus-Schlüssel selbst signiert")
    if not cfg.allow_any_governikus_key and fingerprint not in cfg.allowed_fingerprints:
        raise Rejected(f"Schlüssel {fingerprint} steht nicht auf der Allowlist")
    uids = governikus_certified_uids(cfg, fingerprint, now)
    if not uids:
        raise Rejected(f"Schlüssel {fingerprint} trägt keine gültige Governikus-Beglaubigung")
    if check_age:
        age = now - signed_at
        if age > cfg.max_signature_age_seconds:
            raise Rejected(f"Signatur zu alt ({int(age)} s)")
        if age < -300:
            raise Rejected("Signaturzeit liegt in der Zukunft")

    subject, text, attachments = extract_content(signed)
    replay_key = hashlib.sha256(
        fingerprint.encode() + b"\0" + str(signed_at).encode() + b"\0" + signed
    ).hexdigest()
    return VerifiedMail(
        fingerprint, uids[0], signed_at, subject, text, attachments, replay_key,
        encrypted=ciphertext is not None,
    )


class ReplayCache:
    """Merkt sich bereits zugestellte Signaturen über Neustarts hinweg."""

    def __init__(self, path: Path, ttl: int) -> None:
        self.path = path
        self.ttl = ttl + 600
        try:
            self.seen: dict[str, float] = json.loads(path.read_text())
        except (OSError, ValueError):
            self.seen = {}

    def check_and_add(self, key: str, now: float | None = None) -> bool:
        """True, wenn der Schlüssel neu ist."""
        now = time.time() if now is None else now
        self.seen = {k: t for k, t in self.seen.items() if now - t < self.ttl}
        if key in self.seen:
            return False
        self.seen[key] = now
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.seen))
        tmp.replace(self.path)
        return True
