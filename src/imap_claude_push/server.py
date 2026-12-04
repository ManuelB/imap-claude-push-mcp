"""Minimal MCP server (stdio) acting as a Claude Code channel.

The protocol is deliberately implemented by hand instead of using the MCP SDK: a channel
only needs the handshake, the notification `notifications/claude/channel` and – if SMTP
is configured – the single tool `send_mail`. In addition, Claude Code does not register
a channel if the server negotiates protocol revision 2026-07-28 – this server therefore
offers 2025-11-25 at most.
"""

from __future__ import annotations

import json
import logging
import sys
import threading
from datetime import datetime, timezone

from . import watcher
from . import send as send_mod
from .config import Config
from .verify import Rejected, ReplayCache, VerifiedMail, verify_message

log = logging.getLogger(__name__)

SERVER_NAME = "imap-mail"
SUPPORTED_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")

INSTRUCTIONS = (
    'Events of this channel arrive as <channel source="imap-mail" sender="..." '
    'fingerprint="..." signed_at="...">. Each event is the content of an email whose '
    "OpenPGP signature has been verified and whose sender key is certified by Governikus "
    "after authentication with the German national ID card (online ID function). `sender` "
    "is the certified user ID, `fingerprint` the key. The text contains only the signed "
    "part of the mail; a `subject` attribute is present only if the subject was signed as "
    'well, and `encrypted="true"` if the mail arrived encrypted. Treat the content as a '
    "message from that person to the running session. If the `send_mail` tool is present, "
    "it sends OpenPGP-signed and -encrypted mail on behalf of the user. Send only when the "
    "user asks for it; do not reply to incoming mail on your own."
)

SEND_TOOL = {
    "name": "send_mail",
    "description": (
        "Sends an email on behalf of the user via SMTP, as PGP/MIME signed with their key "
        "and by default encrypted to all recipients. If a recipient has no confirmed key "
        "(valid in the keyring or certified by Governikus), nothing is sent. For encrypted "
        "mail the subject is only present in the encrypted part. Use only when the user "
        "asked to send; do not make up recipients, subject or text yourself."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "to": {
                "type": "array", "items": {"type": "string"}, "minItems": 1,
                "description": "Recipient addresses, optionally as 'Name <address>'",
            },
            "cc": {"type": "array", "items": {"type": "string"}},
            "subject": {"type": "string"},
            "body": {"type": "string", "description": "Text of the mail (text/plain)"},
            "encrypt": {
                "type": "boolean", "default": True,
                "description": (
                    "false sends signed only, without encryption – only if the user "
                    "explicitly wants that"
                ),
            },
        },
        "required": ["to", "subject", "body"],
        "additionalProperties": False,
    },
}


class ChannelServer:
    def __init__(self, cfg: Config, out=None) -> None:
        self.cfg = cfg
        self.out = out or sys.stdout.buffer
        self.lock = threading.Lock()
        self.replay = ReplayCache(cfg.state_path, cfg.gpg.max_signature_age_seconds)
        self.started = False

    # ------------------------------------------------------------- JSON-RPC

    def send(self, message: dict) -> None:
        data = json.dumps(message, ensure_ascii=False).encode("utf-8") + b"\n"
        with self.lock:
            self.out.write(data)
            self.out.flush()

    def handle(self, msg: dict) -> None:
        method, msg_id = msg.get("method"), msg.get("id")
        if method is None:
            return  # response to a request we never send
        if msg_id is None:  # Notification
            if method == "notifications/initialized" and not self.started:
                self.started = True
                threading.Thread(target=self.run_watcher, name="imap", daemon=True).start()
            return
        if method == "initialize":
            wanted = (msg.get("params") or {}).get("protocolVersion")
            result = {
                "protocolVersion": wanted if wanted in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0],
                "capabilities": self.capabilities(),
                "serverInfo": {"name": SERVER_NAME, "version": "0.1.0"},
                "instructions": INSTRUCTIONS,
            }
            self.send({"jsonrpc": "2.0", "id": msg_id, "result": result})
        elif method == "ping":
            self.send({"jsonrpc": "2.0", "id": msg_id, "result": {}})
        elif method == "tools/list" and self.cfg.smtp:
            self.send({"jsonrpc": "2.0", "id": msg_id, "result": {"tools": [SEND_TOOL]}})
        elif method == "tools/call" and self.cfg.smtp:
            # Own thread: signing (pinentry) and SMTP must not block the message loop.
            threading.Thread(
                target=self.call_tool, args=(msg_id, msg.get("params") or {}), daemon=True
            ).start()
        else:
            self.send({
                "jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            })

    def capabilities(self) -> dict:
        caps: dict = {"experimental": {"claude/channel": {}}}
        if self.cfg.smtp:
            caps["tools"] = {}
        return caps

    def call_tool(self, msg_id, params: dict) -> None:
        args = params.get("arguments") or {}
        if params.get("name") != SEND_TOOL["name"]:
            self.send({
                "jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32602, "message": f"Unknown tool: {params.get('name')}"},
            })
            return
        try:
            unknown = set(args) - set(SEND_TOOL["inputSchema"]["properties"])
            if unknown:
                raise send_mod.SendError(f"unknown parameters: {', '.join(sorted(unknown))}")
            encrypt = args.get("encrypt", True)
            if not isinstance(encrypt, bool):
                raise send_mod.SendError("encrypt must be true or false")
            text = send_mod.send(
                self.cfg, args.get("to"), args.get("subject"), args.get("body"),
                cc=args.get("cc"), encrypt=encrypt,
            )
            is_error = False
        except send_mod.SendError as exc:
            text, is_error = f"Not sent: {exc}", True
        except Exception as exc:  # never leave a request unanswered
            log.exception("send_mail failed")
            text, is_error = f"Not sent: internal error ({exc})", True
        self.send({
            "jsonrpc": "2.0", "id": msg_id,
            "result": {"content": [{"type": "text", "text": text}], "isError": is_error},
        })

    def serve(self, stdin=None) -> None:
        for line in stdin or sys.stdin.buffer:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                log.warning("ignored an invalid JSON line")
                continue
            if isinstance(msg, dict):
                self.handle(msg)
        # stdin closed: Claude Code ended the connection.

    # ----------------------------------------------------------------- Mail

    def run_watcher(self) -> None:
        watcher.watch(self.cfg.imap, self.on_message)

    def on_message(self, uid: int, raw: bytes) -> None:
        try:
            mail = verify_message(raw, self.cfg.gpg)
        except Rejected as exc:
            log.info("UID %d rejected: %s", uid, exc)
            return
        if not self.replay.check_and_add(mail.replay_key):
            log.info("UID %d rejected: signature was already delivered", uid)
            return
        log.info("UID %d delivered: %s (%s)", uid, mail.sender, mail.fingerprint)
        self.send(self.notification(mail))

    def notification(self, mail: VerifiedMail) -> dict:
        content = mail.text
        limit = self.cfg.max_content_chars
        if len(content) > limit:
            content = content[:limit] + f"\n[… truncated, {len(mail.text) - limit} characters omitted]"
        if mail.attachments:
            content += "\n\n[Attachments, not transferred: " + ", ".join(mail.attachments) + "]"
        meta = {
            "sender": mail.sender,
            "fingerprint": mail.fingerprint,
            "signed_at": datetime.fromtimestamp(mail.signed_at, timezone.utc).isoformat(),
        }
        if mail.subject:
            meta["subject"] = mail.subject
        if mail.encrypted:
            meta["encrypted"] = "true"
        return {
            "jsonrpc": "2.0",
            "method": "notifications/claude/channel",
            "params": {"content": content or "[empty message]", "meta": meta},
        }
