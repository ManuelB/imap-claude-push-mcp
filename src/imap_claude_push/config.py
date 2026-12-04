"""Load the configuration from a TOML file."""

from __future__ import annotations

import os
import shlex
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

# Governikus OpenPGP signature service (German national ID card / online ID function),
# published at https://pgp.governikus.de/
GOVERNIKUS_FINGERPRINT = "864E8B951ECFC04AF2BB233E5E5CCCB4A4BF43D7"

DEFAULT_CONFIG_PATH = Path("~/.config/imap-claude-push/config.toml")
DEFAULT_STATE_PATH = Path("~/.local/state/imap-claude-push/seen.json")


class ConfigError(Exception):
    pass


def normalize_fingerprint(value: str) -> str:
    fpr = "".join(value.split()).upper().removeprefix("0X")
    if len(fpr) not in (40, 64) or any(c not in "0123456789ABCDEF" for c in fpr):
        raise ConfigError(f"Invalid fingerprint (the full fingerprint is required): {value!r}")
    return fpr


@dataclass
class GpgConfig:
    binary: str = "gpg"
    homedir: str | None = None
    governikus_fingerprint: str = GOVERNIKUS_FINGERPRINT
    allowed_fingerprints: frozenset[str] = frozenset()
    allow_any_governikus_key: bool = False
    max_signature_age_seconds: int = 3600
    decrypt: bool = True  # decrypt encrypted mail (multipart/encrypted)
    signing_key: str | None = None  # own key for outgoing mail
    allow_unverified_recipient_keys: bool = False


@dataclass
class ImapConfig:
    host: str = ""
    port: int = 993
    username: str = ""
    password: str = field(default="", repr=False)
    folder: str = "INBOX"
    max_message_bytes: int = 2_000_000


@dataclass
class SmtpConfig:
    host: str = ""
    port: int = 465
    username: str = ""
    password: str = field(default="", repr=False)
    sender: str = ""  # From address, optionally with a name: "Erika <erika@example.org>"
    starttls: bool = False  # False = implicit TLS (port 465)
    sent_folder: str | None = None  # store a copy here via IMAP


@dataclass
class Config:
    imap: ImapConfig
    gpg: GpgConfig
    smtp: SmtpConfig | None = None
    max_content_chars: int = 20_000
    state_path: Path = DEFAULT_STATE_PATH


def config_path() -> Path:
    return Path(os.environ.get("IMAP_CLAUDE_PUSH_CONFIG") or DEFAULT_CONFIG_PATH).expanduser()


def load_gpg_config(data: dict) -> GpgConfig:
    g = dict(data.get("gpg", {}))
    cfg = GpgConfig(
        binary=g.get("binary", "gpg"),
        homedir=str(Path(g["homedir"]).expanduser()) if g.get("homedir") else None,
        governikus_fingerprint=normalize_fingerprint(
            g.get("governikus_fingerprint", GOVERNIKUS_FINGERPRINT)
        ),
        allowed_fingerprints=frozenset(
            normalize_fingerprint(f) for f in g.get("allowed_fingerprints", [])
        ),
        allow_any_governikus_key=bool(g.get("allow_any_governikus_key", False)),
        max_signature_age_seconds=int(g.get("max_signature_age_seconds", 3600)),
        decrypt=bool(g.get("decrypt", True)),
        signing_key=normalize_fingerprint(g["signing_key"]) if g.get("signing_key") else None,
        allow_unverified_recipient_keys=bool(g.get("allow_unverified_recipient_keys", False)),
    )
    if not cfg.allowed_fingerprints and not cfg.allow_any_governikus_key:
        raise ConfigError(
            "[gpg] allowed_fingerprints is empty. List the fingerprints of the senders that "
            "may write into the session – or set allow_any_governikus_key = true if really "
            "ANY person with a Governikus-certified key should be allowed to."
        )
    return cfg


def _host_env() -> dict[str, str]:
    """Environment without the variables of a snap package.

    If uv is installed as a snap, all child processes inherit SNAP_NAME and friends.
    libsecret then believes it is running inside a snap, queries its own file backend
    instead of the keyring, and `secret-tool lookup` does not find the entry (exit 1, no
    output).
    """
    return {k: v for k, v in os.environ.items() if k != "SNAP" and not k.startswith("SNAP_")}


def _password(i: dict, env_name: str = "IMAP_PASSWORD") -> str:
    if os.environ.get(env_name):
        return os.environ[env_name]
    if i.get("password_command"):
        try:
            proc = subprocess.run(
                shlex.split(i["password_command"]),
                capture_output=True, text=True, timeout=30, env=_host_env(),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ConfigError(f"password_command failed: {exc}") from exc
        password = proc.stdout.rstrip("\r\n")
        if proc.returncode != 0 or not password:
            detail = proc.stderr.strip() or "no output (entry not found?)"
            raise ConfigError(
                f"password_command failed (exit {proc.returncode}): {detail}"
            )
        return password
    if i.get("password"):
        return str(i["password"])
    raise ConfigError(
        f"No password: set {env_name} or configure password_command."
    )


def load_raw(path: Path | None = None) -> dict:
    path = path or config_path()
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"Configuration file missing: {path} (see config.example.toml)") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def load_imap_config(data: dict) -> ImapConfig:
    i = dict(data.get("imap", {}))
    for key in ("host", "username"):
        if not i.get(key):
            raise ConfigError(f"[imap] {key} is missing")
    return ImapConfig(
        host=i["host"],
        port=int(i.get("port", 993)),
        username=i["username"],
        password=_password(i),
        folder=i.get("folder", "INBOX"),
        max_message_bytes=int(i.get("max_message_bytes", 2_000_000)),
    )


def load_smtp_config(data: dict, imap: ImapConfig) -> SmtpConfig | None:
    """[smtp] is optional; without the section there is no tool for sending."""
    if "smtp" not in data:
        return None
    s = dict(data["smtp"])
    for key in ("host", "from"):
        if not s.get(key):
            raise ConfigError(f"[smtp] {key} is missing")
    port = int(s.get("port", 465))
    # Deliberately no generic SMTP_PASSWORD: other programs set that too.
    env_name = "IMAP_CLAUDE_PUSH_SMTP_PASSWORD"
    own_password = s.get("password_command") or s.get("password") or os.environ.get(env_name)
    return SmtpConfig(
        host=s["host"],
        port=port,
        username=s.get("username", imap.username),
        # Without its own setting, SMTP uses the IMAP credentials.
        password=_password(s, env_name) if own_password else imap.password,
        sender=s["from"],
        starttls=bool(s.get("starttls", port != 465)),
        sent_folder=s.get("sent_folder") or None,
    )


def load(path: Path | None = None) -> Config:
    data = load_raw(path)
    imap = load_imap_config(data)
    return Config(
        imap=imap,
        gpg=load_gpg_config(data),
        smtp=load_smtp_config(data, imap),
        max_content_chars=int(data.get("max_content_chars", 20_000)),
        state_path=Path(data.get("state_path", DEFAULT_STATE_PATH)).expanduser(),
    )
