import sys

import pytest

from imap_claude_push import config
from imap_claude_push.config import ConfigError


def test_password_command_does_not_see_snap_variables(monkeypatch):
    # uv as a snap passes on SNAP_NAME; with it libsecret does not find the keyring.
    monkeypatch.delenv("IMAP_PASSWORD", raising=False)
    monkeypatch.setenv("SNAP", "/snap/astral-uv/1")
    monkeypatch.setenv("SNAP_NAME", "astral-uv")
    code = "import os; print('snap' if any(k.startswith('SNAP') for k in os.environ) else 'secret')"
    assert config._password({"password_command": f'{sys.executable} -c "{code}"'}) == "secret"


@pytest.mark.parametrize("code", ["raise SystemExit(1)", "pass"])
def test_password_command_without_result_is_a_config_error(monkeypatch, code):
    monkeypatch.delenv("IMAP_PASSWORD", raising=False)
    with pytest.raises(ConfigError, match="password_command failed"):
        config._password({"password_command": f'{sys.executable} -c "{code}"'})


def test_smtp_reuses_imap_credentials_and_ignores_foreign_smtp_password(monkeypatch):
    # Other programs set SMTP_PASSWORD too – it must not take effect here.
    monkeypatch.setenv("SMTP_PASSWORD", "wrong")
    monkeypatch.delenv("IMAP_CLAUDE_PUSH_SMTP_PASSWORD", raising=False)
    imap = config.ImapConfig(host="imap.example.org", username="me", password="secret")
    assert config.load_smtp_config({}, imap) is None
    smtp = config.load_smtp_config({"smtp": {"host": "smtp.example.org", "from": "a@example.org"}}, imap)
    assert (smtp.username, smtp.password, smtp.port, smtp.starttls) == ("me", "secret", 465, False)
    smtp = config.load_smtp_config(
        {"smtp": {"host": "h", "from": "a@example.org", "port": 587, "password": "own"}}, imap
    )
    assert (smtp.password, smtp.starttls) == ("own", True)
    with pytest.raises(ConfigError, match="from is missing"):
        config.load_smtp_config({"smtp": {"host": "h"}}, imap)
