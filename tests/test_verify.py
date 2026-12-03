"""Tests mit einem Wegwerf-Keyring: ein nachgebauter "Governikus"-Schlüssel beglaubigt Alice."""

from __future__ import annotations

import io
import json
import subprocess
import time

import pytest

from imap_claude_push.config import Config, GpgConfig, ImapConfig
from imap_claude_push.server import ChannelServer
from imap_claude_push.verify import Rejected, ReplayCache, verify_message

BODY = (
    "Content-Type: text/plain; charset=utf-8\r\n"
    "Content-Transfer-Encoding: 8bit\r\n"
    "\r\n"
    "Bitte führe die Tests aus.\r\n"
).encode()


def gpg(home, *args, data=None):
    proc = subprocess.run(
        ["gpg", "--homedir", str(home), "--batch", "--no-tty", "--pinentry-mode", "loopback",
         "--passphrase", "", *args],
        input=data, capture_output=True,
    )
    assert proc.returncode == 0, proc.stderr.decode()
    return proc.stdout


def make_key(home, uid):
    gpg(home, "--quick-generate-key", uid, "ed25519", "sign,cert", "never")
    out = gpg(home, "--with-colons", "--list-keys", uid).decode()
    fpr = next(line.split(":")[9] for line in out.splitlines() if line.startswith("fpr"))
    gpg(home, "--quick-add-key", fpr, "cv25519", "encr", "never")
    return fpr


@pytest.fixture(scope="module")
def keyring(tmp_path_factory):
    home = tmp_path_factory.mktemp("gnupg")
    home.chmod(0o700)
    keys = {
        "gov": make_key(home, "Test Signaturservice <gov@example.org>"),
        "alice": make_key(home, "Alice Beispiel <alice@example.org>"),
        "mallory": make_key(home, "Mallory <mallory@example.org>"),
    }
    gpg(home, "--yes", "-u", keys["gov"], "--quick-sign-key", keys["alice"])
    yield home, keys
    subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "all"], capture_output=True)


def cfg_for(keyring, **kw):
    home, keys = keyring
    kw.setdefault("allowed_fingerprints", frozenset({keys["alice"], keys["mallory"]}))
    return GpgConfig(homedir=str(home), governikus_fingerprint=keys["gov"], **kw)


def signed_mail(keyring, signer="alice", body=BODY, newline=b"\r\n"):
    home, keys = keyring
    sig = gpg(home, "-u", keys[signer], "--armor", "--detach-sign", data=body)
    raw = b"\r\n".join([
        b"From: Irgendwer <irgendwer@example.org>",
        b"Subject: unsignierter Betreff",
        b'Content-Type: multipart/signed; micalg=pgp-sha512; protocol="application/pgp-signature"; boundary="BOUND"',
        b"",
        b"--BOUND",
        body,
        b"--BOUND",
        b'Content-Type: application/pgp-signature; name="signature.asc"',
        b"",
        sig.replace(b"\n", b"\r\n"),
        b"--BOUND--",
        b"",
    ])
    return raw.replace(b"\r\n", newline)


def test_accepts_certified_sender(keyring):
    mail = verify_message(signed_mail(keyring), cfg_for(keyring))
    assert mail.fingerprint == keyring[1]["alice"]
    assert mail.sender == "Alice Beispiel <alice@example.org>"
    assert mail.text == "Bitte führe die Tests aus."
    assert mail.subject is None  # der Betreff im äußeren Header ist nicht signiert


def test_accepts_bare_lf_line_endings(keyring):
    assert verify_message(signed_mail(keyring, newline=b"\n"), cfg_for(keyring)).text


def test_rejects_key_without_governikus_certification(keyring):
    with pytest.raises(Rejected, match="Governikus-Beglaubigung"):
        verify_message(signed_mail(keyring, signer="mallory"), cfg_for(keyring))


def test_rejects_key_not_on_allowlist(keyring):
    cfg = cfg_for(keyring, allowed_fingerprints=frozenset({keyring[1]["mallory"]}))
    with pytest.raises(Rejected, match="Allowlist"):
        verify_message(signed_mail(keyring), cfg)


def test_allow_any_governikus_key(keyring):
    cfg = cfg_for(keyring, allowed_fingerprints=frozenset(), allow_any_governikus_key=True)
    assert verify_message(signed_mail(keyring), cfg).text
    with pytest.raises(Rejected, match="Governikus-Beglaubigung"):
        verify_message(signed_mail(keyring, signer="mallory"), cfg)


def test_rejects_tampered_body(keyring):
    raw = signed_mail(keyring).replace(b"Tests aus", b"Tests nicht aus")
    with pytest.raises(Rejected, match="Signatur ungültig"):
        verify_message(raw, cfg_for(keyring))


def test_rejects_signature_by_the_certifying_key_itself(keyring):
    with pytest.raises(Rejected):
        verify_message(signed_mail(keyring, signer="gov"), cfg_for(keyring))


def test_rejects_unsigned_mail(keyring):
    with pytest.raises(Rejected, match="multipart/signed"):
        verify_message(b"Subject: x\r\nContent-Type: text/plain\r\n\r\nrm -rf /\r\n", cfg_for(keyring))


def test_rejects_old_signature(keyring):
    raw = signed_mail(keyring)
    with pytest.raises(Rejected, match="zu alt"):
        verify_message(raw, cfg_for(keyring), now=time.time() + 7200)
    assert verify_message(raw, cfg_for(keyring), now=time.time() + 7200, check_age=False)


def test_rejects_revoked_certification(keyring, tmp_path):
    """Eine von der Beglaubigungsstelle widerrufene Beglaubigung zählt nicht mehr."""
    home, keys = keyring
    carol = make_key(home, "Carol <carol@example.org>")
    gpg(home, "--yes", "-u", keys["gov"], "--quick-sign-key", carol)
    keys["carol"] = carol
    cfg = cfg_for(keyring, allow_any_governikus_key=True)
    raw = signed_mail(keyring, signer="carol")
    assert verify_message(raw, cfg).sender.startswith("Carol")
    time.sleep(1.1)  # der Widerruf muss einen späteren Zeitstempel tragen
    gpg(home, "--yes", "-u", keys["gov"], "--quick-revoke-sig", carol, keys["gov"])
    with pytest.raises(Rejected, match="Governikus-Beglaubigung"):
        verify_message(raw, cfg)


def test_replay_cache(tmp_path):
    path = tmp_path / "state" / "seen.json"
    assert ReplayCache(path, 3600).check_and_add("k")
    assert not ReplayCache(path, 3600).check_and_add("k")  # übersteht Neustarts
    assert ReplayCache(path, 3600).check_and_add("k", now=time.time() + 10_000)


def test_server_handshake_and_delivery(keyring, tmp_path):
    out = io.BytesIO()
    cfg = Config(imap=ImapConfig(), gpg=cfg_for(keyring), state_path=tmp_path / "seen.json")
    server = ChannelServer(cfg, out=out)
    server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2026-07-28"}})
    server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    raw = signed_mail(keyring)
    server.on_message(7, raw)
    server.on_message(8, raw)  # Wiedereinspielung
    server.on_message(9, signed_mail(keyring, signer="mallory"))
    init, unknown, *events = [json.loads(line) for line in out.getvalue().splitlines()]

    assert init["result"]["protocolVersion"] == "2025-11-25"
    assert init["result"]["capabilities"] == {"experimental": {"claude/channel": {}}}
    assert unknown["error"]["code"] == -32601
    assert len(events) == 1
    assert events[0]["method"] == "notifications/claude/channel"
    assert events[0]["params"]["content"] == "Bitte führe die Tests aus."
    assert events[0]["params"]["meta"]["fingerprint"] == keyring[1]["alice"]
    assert all(k.isidentifier() for k in events[0]["params"]["meta"])
