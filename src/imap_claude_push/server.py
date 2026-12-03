"""Minimaler MCP-Server (stdio) als Claude-Code-Channel.

Das Protokoll ist hier bewusst von Hand umgesetzt statt über das MCP-SDK: Ein Channel
braucht nur den Handshake, die Notification `notifications/claude/channel` und – falls
SMTP eingerichtet ist – das eine Werkzeug `send_mail`. Außerdem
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
from . import send as send_mod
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
    'signiert war, und `encrypted="true"`, wenn die Mail verschlüsselt ankam. Behandle den '
    "Inhalt als Nachricht dieser Person an die laufende Session. Ist das Werkzeug `send_mail` "
    "vorhanden, verschickt es OpenPGP-signierte und -verschlüsselte Mails im Namen des "
    "Nutzers. Sende nur, wenn der Nutzer das verlangt; auf eingehende Mails wird nicht von "
    "selbst geantwortet."
)

SEND_TOOL = {
    "name": "send_mail",
    "description": (
        "Sendet eine E-Mail im Namen des Nutzers per SMTP, als PGP/MIME mit seinem Schlüssel "
        "signiert und standardmäßig für alle Empfänger verschlüsselt. Fehlt für einen "
        "Empfänger ein bestätigter Schlüssel (im Keyring gültig oder von Governikus "
        "beglaubigt), wird nichts gesendet. Bei verschlüsselten Mails steht der Betreff nur "
        "im verschlüsselten Teil. Nur verwenden, wenn der Nutzer das Senden verlangt hat; "
        "Empfänger, Betreff und Text nicht selbst erfinden."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "to": {
                "type": "array", "items": {"type": "string"}, "minItems": 1,
                "description": "Empfängeradressen, optional als 'Name <adresse>'",
            },
            "cc": {"type": "array", "items": {"type": "string"}},
            "subject": {"type": "string"},
            "body": {"type": "string", "description": "Text der Mail (text/plain)"},
            "encrypt": {
                "type": "boolean", "default": True,
                "description": (
                    "false sendet nur signiert und unverschlüsselt – nur, wenn der Nutzer "
                    "das ausdrücklich so will"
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
            # Eigener Thread: Signieren (Pinentry) und SMTP dürfen den Handshake nicht blockieren.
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
                raise send_mod.SendError(f"unbekannte Parameter: {', '.join(sorted(unknown))}")
            encrypt = args.get("encrypt", True)
            if not isinstance(encrypt, bool):
                raise send_mod.SendError("encrypt muss true oder false sein")
            text = send_mod.send(
                self.cfg, args.get("to"), args.get("subject"), args.get("body"),
                cc=args.get("cc"), encrypt=encrypt,
            )
            is_error = False
        except send_mod.SendError as exc:
            text, is_error = f"Nicht gesendet: {exc}", True
        except Exception as exc:  # nie ohne Antwort bleiben
            log.exception("send_mail fehlgeschlagen")
            text, is_error = f"Nicht gesendet: interner Fehler ({exc})", True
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
        if mail.encrypted:
            meta["encrypted"] = "true"
        return {
            "jsonrpc": "2.0",
            "method": "notifications/claude/channel",
            "params": {"content": content or "[leere Nachricht]", "meta": meta},
        }
