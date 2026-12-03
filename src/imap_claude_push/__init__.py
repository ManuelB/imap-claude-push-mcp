"""IMAP-IDLE-Channel für Claude Code: Governikus-beglaubigte, GPG-signierte Mails."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from . import config as config_mod
from .config import ConfigError


def main() -> None:
    parser = argparse.ArgumentParser(prog="imap-claude-push", description=__doc__)
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="als MCP-Channel-Server über stdio laufen (Standard)")
    p_verify = sub.add_parser("verify", help="eine .eml-Datei prüfen, ohne IMAP und ohne Claude")
    p_verify.add_argument("file", type=Path)
    p_verify.add_argument("--ignore-age", action="store_true", help="Alter der Signatur nicht prüfen")
    sub.add_parser("check", help="IMAP-Login und Ordner testen")
    args = parser.parse_args()

    # stdout gehört dem MCP-Protokoll, Logs gehen nach stderr.
    logging.basicConfig(
        stream=sys.stderr, level=logging.INFO, format="%(asctime)s imap-claude-push %(message)s"
    )
    try:
        if args.command == "verify":
            sys.exit(_verify(args))
        elif args.command == "check":
            _check()
        else:
            from .server import ChannelServer

            ChannelServer(config_mod.load()).serve()
    except ConfigError as exc:
        print(f"Konfigurationsfehler: {exc}", file=sys.stderr)
        sys.exit(2)


def _verify(args) -> int:
    from .verify import Rejected, verify_message

    gpg_cfg = config_mod.load_gpg_config(config_mod.load_raw())
    try:
        mail = verify_message(args.file.read_bytes(), gpg_cfg, check_age=not args.ignore_age)
    except Rejected as exc:
        print(f"VERWORFEN: {exc}")
        return 1
    print(f"AKZEPTIERT\nAbsender:    {mail.sender}\nFingerprint: {mail.fingerprint}")
    print(f"Betreff:     {mail.subject or '(nicht signiert)'}\n\n{mail.text}")
    return 0


def _check() -> None:
    from .watcher import connect

    # Nur IMAP prüfen – die GPG-Allowlist ist dafür nicht nötig.
    imap = config_mod.load_imap_config(config_mod.load_raw())
    client = connect(imap)
    info = client.select_folder(imap.folder, readonly=True)
    print(
        f"Login ok. Ordner {imap.folder}: {info.get(b'EXISTS')} Mails, "
        f"IDLE {'verfügbar' if client.has_capability('IDLE') else 'NICHT verfügbar (Polling)'}"
    )
    client.logout()
