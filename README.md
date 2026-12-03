# imap-claude-push

MCP-Server (stdio, Python), der ein IMAP-Postfach per **IMAP IDLE** beobachtet und E-Mails
als [Channel](https://code.claude.com/docs/en/channels)-Ereignis in eine laufende
Claude-Code-Session einspeist – aber nur, wenn die Mail

1. eine gültige **OpenPGP-Signatur** (PGP/MIME, `multipart/signed`) trägt,
2. der signierende Schlüssel vom **Governikus OpenPGP Signaturservice** beglaubigt ist
   (Fingerprint `864E 8B95 1ECF C04A F2BB 233E 5E5C CCB4 A4BF 43D7`, siehe
   <https://pgp.governikus.de/>), der Inhaber sich also mit der Online-Ausweisfunktion des
   Personalausweises authentifiziert hat,
3. der Schlüssel auf der **Allowlist** steht,
4. die Signatur höchstens eine Stunde alt ist und noch nicht zugestellt wurde.

Alles andere wird stillschweigend verworfen (Grund steht im Log auf stderr).

## Einrichtung

```sh
# 1. Governikus-Schlüssel und die Schlüssel der Absender in den GnuPG-Keyring importieren
curl -O https://www.governikus.de/wp-content/uploads/2023/06/governikusPubKey.asc
gpg --show-keys governikusPubKey.asc      # Fingerprint mit dem oben vergleichen!
gpg --import governikusPubKey.asc absender.asc

# 2. Konfiguration
mkdir -p ~/.config/imap-claude-push
install -m 600 config.example.toml ~/.config/imap-claude-push/config.toml
$EDITOR ~/.config/imap-claude-push/config.toml
secret-tool store --label="IMAP Claude Push" service imap-claude-push   # Passwort ablegen

# 3. Testen
uv run imap-claude-push check                       # IMAP-Login, Ordner, IDLE
uv run imap-claude-push verify mail.eml --ignore-age  # eine gespeicherte Mail prüfen
uv run pytest
```

## In Claude Code verwenden

Der Server ist in `.mcp.json` als `imap-mail` eingetragen. Eigene Channels stehen während
der Research Preview nicht auf der Freigabeliste und brauchen deshalb das Entwickler-Flag:

```sh
claude --dangerously-load-development-channels server:imap-mail
```

Für andere Projekte den Server mit absolutem Pfad in `~/.claude.json` eintragen:

```json
"imap-mail": { "command": "uv", "args": ["run", "--project", "/pfad/zu/imap-claude-push-mcp", "imap-claude-push"] }
```

Eine Mail erscheint in der Session so:

```
<channel source="imap-mail" sender="Erika Mustermann <erika@example.org>" fingerprint="…" signed_at="2026-12-03T14:00:00+00:00">
Text der Mail
</channel>
```

Hinweise:

- Ereignisse kommen nur an, solange die Session läuft; zugestellt werden nur Mails, die
  nach dem Start eintreffen. Das Postfach wird read-only geöffnet, Flags bleiben unberührt.
- Channels brauchen eine Anmeldung über claude.ai oder einen Console-API-Key. In Team- und
  Enterprise-Organisationen muss `channelsEnabled` freigeschaltet sein.
- Der Server handelt absichtlich höchstens die MCP-Revision `2025-11-25` aus: Server, die
  `2026-07-28` aushandeln, registriert Claude Code nicht als Channel.
- Wird der Channel nicht registriert, verwirft Claude Code die Ereignisse ohne Fehlermeldung.

## Sicherheit

Ein Channel ist ein Weg, Text direkt vor Claude zu platzieren. Deshalb:

- **Allowlist statt „jeder mit Ausweis“.** Die Governikus-Beglaubigung belegt, *wer* jemand
  ist – nicht, dass diese Person deiner Session Anweisungen geben darf. Ohne
  `allowed_fingerprints` startet der Server nicht, außer du setzt bewusst
  `allow_any_governikus_key = true`.
- **Nur Signiertes wird weitergegeben.** `Subject`, `From` und andere Header sind bei PGP/MIME
  nicht signiert und werden verworfen. `sender` ist die von Governikus beglaubigte User-ID
  des Schlüssels, nicht der `From`-Header.
- Die Beglaubigung wird kryptografisch geprüft und am vollen Fingerprint des
  Governikus-Schlüssels festgemacht; widerrufene oder abgelaufene Beglaubigungen und
  User-IDs zählen nicht.
- Inline-PGP (Clearsign im Text) und verschlüsselte Mails werden nicht unterstützt.
- Anhänge werden nicht übertragen, nur ihre Namen genannt.
