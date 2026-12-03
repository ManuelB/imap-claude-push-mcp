"""Konfiguration aus einer TOML-Datei laden."""

from __future__ import annotations

import os
import shlex
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

# Governikus OpenPGP Signaturservice (Neuer Personalausweis / Online-Ausweisfunktion),
# veröffentlicht auf https://pgp.governikus.de/
GOVERNIKUS_FINGERPRINT = "864E8B951ECFC04AF2BB233E5E5CCCB4A4BF43D7"

DEFAULT_CONFIG_PATH = Path("~/.config/imap-claude-push/config.toml")
DEFAULT_STATE_PATH = Path("~/.local/state/imap-claude-push/seen.json")


class ConfigError(Exception):
    pass


def normalize_fingerprint(value: str) -> str:
    fpr = "".join(value.split()).upper().removeprefix("0X")
    if len(fpr) not in (40, 64) or any(c not in "0123456789ABCDEF" for c in fpr):
        raise ConfigError(f"Ungültiger Fingerprint (voller Fingerprint nötig): {value!r}")
    return fpr


@dataclass
class GpgConfig:
    binary: str = "gpg"
    homedir: str | None = None
    governikus_fingerprint: str = GOVERNIKUS_FINGERPRINT
    allowed_fingerprints: frozenset[str] = frozenset()
    allow_any_governikus_key: bool = False
    max_signature_age_seconds: int = 3600
    decrypt: bool = True  # verschlüsselte Mails (multipart/encrypted) entschlüsseln
    signing_key: str | None = None  # eigener Schlüssel für ausgehende Mails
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
    sender: str = ""  # From-Adresse, optional mit Namen: "Erika <erika@example.org>"
    starttls: bool = False  # False = implizites TLS (Port 465)
    sent_folder: str | None = None  # Kopie per IMAP hier ablegen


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
            "[gpg] allowed_fingerprints ist leer. Trage die Fingerprints der Absender ein, "
            "die in die Session schreiben dürfen – oder setze allow_any_governikus_key = true, "
            "wenn wirklich JEDE Person mit Governikus-beglaubigtem Schlüssel das dürfen soll."
        )
    return cfg


def _host_env() -> dict[str, str]:
    """Umgebung ohne die Variablen eines Snap-Pakets.

    Ist uv als Snap installiert, erben alle Kindprozesse SNAP_NAME & Co. libsecret hält
    sich dann selbst für eine Snap-Anwendung, fragt statt des Schlüsselbunds ein eigenes
    Datei-Backend ab, und `secret-tool lookup` findet den Eintrag nicht (Exit 1, keine
    Ausgabe).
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
            raise ConfigError(f"password_command fehlgeschlagen: {exc}") from exc
        password = proc.stdout.rstrip("\r\n")
        if proc.returncode != 0 or not password:
            detail = proc.stderr.strip() or "keine Ausgabe (Eintrag nicht gefunden?)"
            raise ConfigError(
                f"password_command fehlgeschlagen (Exit {proc.returncode}): {detail}"
            )
        return password
    if i.get("password"):
        return str(i["password"])
    raise ConfigError(
        f"Kein Passwort: {env_name} setzen oder password_command konfigurieren."
    )


def load_raw(path: Path | None = None) -> dict:
    path = path or config_path()
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"Konfigurationsdatei fehlt: {path} (siehe config.example.toml)") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def load_imap_config(data: dict) -> ImapConfig:
    i = dict(data.get("imap", {}))
    for key in ("host", "username"):
        if not i.get(key):
            raise ConfigError(f"[imap] {key} fehlt")
    return ImapConfig(
        host=i["host"],
        port=int(i.get("port", 993)),
        username=i["username"],
        password=_password(i),
        folder=i.get("folder", "INBOX"),
        max_message_bytes=int(i.get("max_message_bytes", 2_000_000)),
    )


def load_smtp_config(data: dict, imap: ImapConfig) -> SmtpConfig | None:
    """[smtp] ist optional; ohne den Abschnitt gibt es kein Werkzeug zum Senden."""
    if "smtp" not in data:
        return None
    s = dict(data["smtp"])
    for key in ("host", "from"):
        if not s.get(key):
            raise ConfigError(f"[smtp] {key} fehlt")
    port = int(s.get("port", 465))
    # Bewusst kein generisches SMTP_PASSWORD: das setzen auch andere Programme.
    env_name = "IMAP_CLAUDE_PUSH_SMTP_PASSWORD"
    own_password = s.get("password_command") or s.get("password") or os.environ.get(env_name)
    return SmtpConfig(
        host=s["host"],
        port=port,
        username=s.get("username", imap.username),
        # Ohne eigene Angabe gelten die IMAP-Zugangsdaten auch für SMTP.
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
