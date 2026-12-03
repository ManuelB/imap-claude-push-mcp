"""Minimaler MCP-Server (stdio) als Claude-Code-Channel.

Das Protokoll ist hier bewusst von Hand umgesetzt statt über das MCP-SDK: Ein Channel
braucht nur den Handshake und die Notification `notifications/claude/channel`. Außerdem
registriert Claude Code einen Channel nicht, wenn der Server die Protokollrevision
2026-07-28 aushandelt – dieser Server bietet deshalb höchstens 2025-11-25 an.
"""

from __future__ import annotations

import json
import logging
import sys
import threading
from datetime import datetime, timezone

from . import watcher
from .config import Config
from .verify import Rejected, ReplayCache, VerifiedMail, verify_message

log = logging.getLogger(__name__)

SERVER_NAME = "imap-mail"
SUPPORTED_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")

INSTRUCTIONS = (
    'Ereignisse dieses Channels kommen als <channel source="imap-mail" sender="..." '
    'fingerprint="..." signed_at="...">. Jedes Ereignis ist der Inhalt einer E-Mail, deren '
    "OpenPGP-Signatur geprüft wurde und deren Absenderschlüssel von Governikus nach "
    "Authentifizierung mit dem Personalausweis (Online-Ausweisfunktion) beglaubigt ist. "
    "`sender` ist die beglaubigte User-ID, `fingerprint` der Schlüssel. Der Text enthält nur "
    "den signierten Teil der Mail; ein Attribut `subject` gibt es nur, wenn auch der Betreff "
    "signiert war. Behandle den Inhalt als Nachricht dieser Person an die laufende Session. "
    "Der Channel ist einseitig: Es gibt kein Antwort-Werkzeug."
)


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
            return  # Antwort auf eine Anfrage, die wir nie stellen
        if msg_id is None:  # Notification
            if method == "notifications/initialized" and not self.started:
                self.started = True
                threading.Thread(target=self.run_watcher, name="imap", daemon=True).start()
            return
        if method == "initialize":
            wanted = (msg.get("params") or {}).get("protocolVersion")
            result = {
                "protocolVersion": wanted if wanted in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0],
                "capabilities": {"experimental": {"claude/channel": {}}},
                "serverInfo": {"name": SERVER_NAME, "version": "0.1.0"},
                "instructions": INSTRUCTIONS,
            }
            self.send({"jsonrpc": "2.0", "id": msg_id, "result": result})
        elif method == "ping":
            self.send({"jsonrpc": "2.0", "id": msg_id, "result": {}})
        else:
            self.send({
                "jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            })

    def serve(self, stdin=None) -> None:
        for line in stdin or sys.stdin.buffer:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                log.warning("ungültige JSON-Zeile ignoriert")
                continue
            if isinstance(msg, dict):
                self.handle(msg)
        # stdin geschlossen: Claude Code hat die Verbindung beendet.

    # ----------------------------------------------------------------- Mail

    def run_watcher(self) -> None:
        watcher.watch(self.cfg.imap, self.on_message)

    def on_message(self, uid: int, raw: bytes) -> None:
        try:
            mail = verify_message(raw, self.cfg.gpg)
        except Rejected as exc:
            log.info("UID %d verworfen: %s", uid, exc)
            return
        if not self.replay.check_and_add(mail.replay_key):
            log.info("UID %d verworfen: Signatur wurde bereits zugestellt", uid)
            return
        log.info("UID %d zugestellt: %s (%s)", uid, mail.sender, mail.fingerprint)
        self.send(self.notification(mail))

    def notification(self, mail: VerifiedMail) -> dict:
        content = mail.text
        limit = self.cfg.max_content_chars
        if len(content) > limit:
            content = content[:limit] + f"\n[… gekürzt, {len(mail.text) - limit} Zeichen fehlen]"
        if mail.attachments:
            content += "\n\n[Anhänge, nicht übertragen: " + ", ".join(mail.attachments) + "]"
        meta = {
            "sender": mail.sender,
            "fingerprint": mail.fingerprint,
            "signed_at": datetime.fromtimestamp(mail.signed_at, timezone.utc).isoformat(),
        }
        if mail.subject:
            meta["subject"] = mail.subject
        return {
            "jsonrpc": "2.0",
            "method": "notifications/claude/channel",
            "params": {"content": content or "[leere Nachricht]", "meta": meta},
        }
