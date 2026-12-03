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
