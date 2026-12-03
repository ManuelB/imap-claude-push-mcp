"""IMAP IDLE channel for Claude Code: Governikus-certified, GPG-signed mail."""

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
    sub.add_parser("serve", help="run as an MCP channel server over stdio (default)")
    p_verify = sub.add_parser("verify", help="check an .eml file, without IMAP and without Claude")
    p_verify.add_argument("file", type=Path)
    p_verify.add_argument("--ignore-age", action="store_true", help="do not check the signature age")
    sub.add_parser("check", help="test the IMAP and SMTP logins")
    p_send = sub.add_parser("send", help="send a signed/encrypted mail, body from stdin")
    p_send.add_argument("--to", action="append", required=True, metavar="ADDRESS")
    p_send.add_argument("--cc", action="append", metavar="ADDRESS")
    p_send.add_argument("--subject", required=True)
    p_send.add_argument("--no-encrypt", action="store_true", help="sign only")
    p_send.add_argument("--dry-run", action="store_true", help="print the mail instead of sending it")
    args = parser.parse_args()

    # stdout belongs to the MCP protocol, logs go to stderr.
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
        print(f"Configuration error: {exc}", file=sys.stderr)
        sys.exit(2)


def _verify(args) -> int:
    from .verify import Rejected, verify_message

    gpg_cfg = config_mod.load_gpg_config(config_mod.load_raw())
    try:
        mail = verify_message(args.file.read_bytes(), gpg_cfg, check_age=not args.ignore_age)
    except Rejected as exc:
        print(f"REJECTED: {exc}")
        return 1
    print(f"ACCEPTED\nSender:      {mail.sender}\nFingerprint: {mail.fingerprint}")
    print(f"Subject:     {mail.subject or '(not signed)'}\n\n{mail.text}")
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
            print(f"\n--- not sent (--dry-run) ---\n{mail.summary()}", file=sys.stderr)
            return 0
        warning = send.deliver(cfg, mail)
    except send.SendError as exc:
        print(f"NOT SENT: {exc}", file=sys.stderr)
        return 1
    print("Sent.\n" + mail.summary() + (f"\nNote: {warning}" if warning else ""))
    return 0


def _check() -> None:
    from .watcher import connect

    # Only the logins are checked – the GPG allowlist is not needed for that.
    raw = config_mod.load_raw()
    imap = config_mod.load_imap_config(raw)
    client = connect(imap)
    info = client.select_folder(imap.folder, readonly=True)
    print(
        f"Login ok. Folder {imap.folder}: {info.get(b'EXISTS')} messages, "
        f"IDLE {'available' if client.has_capability('IDLE') else 'NOT available (polling)'}"
    )
    client.logout()

    smtp = config_mod.load_smtp_config(raw, imap)
    if smtp is None:
        print("SMTP not configured ([smtp] missing): the send_mail tool is disabled.")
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
        print(f"SMTP login FAILED ({smtp.username}@{smtp.host}:{smtp.port}): {exc}")
        sys.exit(1)
    print(f"SMTP login ok ({smtp.host}:{smtp.port}), sender {smtp.sender}")
