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
    sub.add_parser("check", help="IMAP- und SMTP-Login testen")
    p_send = sub.add_parser("send", help="signierte/verschlüsselte Mail senden, Text von stdin")
    p_send.add_argument("--to", action="append", required=True, metavar="ADRESSE")
    p_send.add_argument("--cc", action="append", metavar="ADRESSE")
    p_send.add_argument("--subject", required=True)
    p_send.add_argument("--no-encrypt", action="store_true", help="nur signieren")
    p_send.add_argument("--dry-run", action="store_true", help="Mail nur ausgeben, nicht senden")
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
        elif args.command == "send":
            sys.exit(_send(args))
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


def _send(args) -> int:
    from . import send

    cfg = config_mod.load()
    try:
        mail = send.build(
            cfg, args.to, args.subject, sys.stdin.read(), cc=args.cc, encrypt=not args.no_encrypt
        )
        if args.dry_run:
            sys.stdout.buffer.write(mail.raw)
            print(f"\n--- nicht gesendet (--dry-run) ---\n{mail.summary()}", file=sys.stderr)
            return 0
        warning = send.deliver(cfg, mail)
    except send.SendError as exc:
        print(f"NICHT GESENDET: {exc}", file=sys.stderr)
        return 1
    print("Gesendet.\n" + mail.summary() + (f"\nHinweis: {warning}" if warning else ""))
    return 0


def _check() -> None:
    from .watcher import connect

    # Nur die Zugänge prüfen – die GPG-Allowlist ist dafür nicht nötig.
    raw = config_mod.load_raw()
    imap = config_mod.load_imap_config(raw)
    client = connect(imap)
    info = client.select_folder(imap.folder, readonly=True)
    print(
        f"Login ok. Ordner {imap.folder}: {info.get(b'EXISTS')} Mails, "
        f"IDLE {'verfügbar' if client.has_capability('IDLE') else 'NICHT verfügbar (Polling)'}"
    )
    client.logout()

    smtp = config_mod.load_smtp_config(raw, imap)
    if smtp is None:
        print("SMTP nicht eingerichtet ([smtp] fehlt): Werkzeug send_mail ist abgeschaltet.")
        return
    import smtplib
    import ssl

    context = ssl.create_default_context()
    try:
        if smtp.starttls:
            server = smtplib.SMTP(smtp.host, smtp.port, timeout=60)
            server.starttls(context=context)
        else:
            server = smtplib.SMTP_SSL(smtp.host, smtp.port, timeout=60, context=context)
        with server:
            server.login(smtp.username, smtp.password)
    except (OSError, smtplib.SMTPException) as exc:
        print(f"SMTP-Login FEHLGESCHLAGEN ({smtp.username}@{smtp.host}:{smtp.port}): {exc}")
        sys.exit(1)
    print(f"SMTP-Login ok ({smtp.host}:{smtp.port}), Absender {smtp.sender}")
