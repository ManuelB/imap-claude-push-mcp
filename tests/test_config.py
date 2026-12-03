import sys

import pytest

from imap_claude_push import config
from imap_claude_push.config import ConfigError


def test_password_command_sieht_keine_snap_variablen(monkeypatch):
    # uv als Snap vererbt SNAP_NAME; libsecret findet damit den Schlüsselbund nicht.
    monkeypatch.delenv("IMAP_PASSWORD", raising=False)
    monkeypatch.setenv("SNAP", "/snap/astral-uv/1")
    monkeypatch.setenv("SNAP_NAME", "astral-uv")
    code = "import os; print('snap' if any(k.startswith('SNAP') for k in os.environ) else 'geheim')"
    assert config._password({"password_command": f'{sys.executable} -c "{code}"'}) == "geheim"


@pytest.mark.parametrize("code", ["raise SystemExit(1)", "pass"])
def test_password_command_ohne_ergebnis_ist_konfigurationsfehler(monkeypatch, code):
    monkeypatch.delenv("IMAP_PASSWORD", raising=False)
    with pytest.raises(ConfigError, match="password_command fehlgeschlagen"):
        config._password({"password_command": f'{sys.executable} -c "{code}"'})


def test_smtp_uebernimmt_imap_zugang_und_ignoriert_fremdes_smtp_password(monkeypatch):
    # SMTP_PASSWORD setzen auch andere Programme – es darf hier nicht greifen.
    monkeypatch.setenv("SMTP_PASSWORD", "falsch")
    monkeypatch.delenv("IMAP_CLAUDE_PUSH_SMTP_PASSWORD", raising=False)
    imap = config.ImapConfig(host="imap.example.org", username="ich", password="geheim")
    assert config.load_smtp_config({}, imap) is None
    smtp = config.load_smtp_config({"smtp": {"host": "smtp.example.org", "from": "a@example.org"}}, imap)
    assert (smtp.username, smtp.password, smtp.port, smtp.starttls) == ("ich", "geheim", 465, False)
    smtp = config.load_smtp_config(
        {"smtp": {"host": "h", "from": "a@example.org", "port": 587, "password": "eigenes"}}, imap
    )
    assert (smtp.password, smtp.starttls) == ("eigenes", True)
    with pytest.raises(ConfigError, match="from fehlt"):
        config.load_smtp_config({"smtp": {"host": "h"}}, imap)
