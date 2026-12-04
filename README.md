# imap-claude-push

MCP server (stdio, Python) that watches an IMAP mailbox via **IMAP IDLE** and feeds emails
into a running Claude Code session as [channel](https://code.claude.com/docs/en/channels)
events – but only if the mail

1. carries a valid **OpenPGP signature** (PGP/MIME, `multipart/signed`) – encrypted mail
   (`multipart/encrypted`) is decrypted first and then checked the same way,
2. was signed with a key certified by the **Governikus OpenPGP signature service**
   (fingerprint `864E 8B95 1ECF C04A F2BB 233E 5E5C CCB4 A4BF 43D7`, see
   <https://pgp.governikus.de/>), i.e. the key owner authenticated with the online ID
   function of the German national ID card,
3. was signed with a key on the **allowlist**,
4. has a signature that is at most one hour old and has not been delivered before.

Everything else is silently dropped (the reason is logged to stderr).

In the other direction the server provides the **`send_mail`** tool: Claude can use it to
send mail on your behalf, always signed and encrypted by default.

## Setup

```sh
# 1. Import the Governikus key and the senders' keys into the GnuPG keyring
curl -O https://www.governikus.de/wp-content/uploads/2023/06/governikusPubKey.asc
gpg --show-keys governikusPubKey.asc      # compare the fingerprint with the one above!
gpg --import governikusPubKey.asc sender.asc

# 2. Configuration
mkdir -p ~/.config/imap-claude-push
install -m 600 config.example.toml ~/.config/imap-claude-push/config.toml
$EDITOR ~/.config/imap-claude-push/config.toml
secret-tool store --label="IMAP Claude Push" service imap-claude-push   # store the password

# 3. Test
uv run imap-claude-push check                       # IMAP login, folder, IDLE, SMTP login
uv run imap-claude-push verify mail.eml --ignore-age  # check a saved mail
uv run pytest
```

## Using it in Claude Code

The server is registered in `.mcp.json` as `imap-mail`. During the research preview, custom
channels are not on the approved list and therefore need the developer flag:

```sh
claude --dangerously-load-development-channels server:imap-mail
```

For other projects, register the server with an absolute path in `~/.claude.json`:

```json
"imap-mail": { "command": "uv", "args": ["run", "--project", "/path/to/imap-claude-push-mcp", "imap-claude-push"] }
```

### Several mailboxes

One server process watches one mailbox. For a second account, write a second configuration
file with its own `state_path` and register the server again under a different name, pointing
`IMAP_CLAUDE_PUSH_CONFIG` at that file (see `imap-mail-gmx` in `.mcp.json`):

```json
"imap-mail-gmx": {
  "command": "uv",
  "args": ["run", "imap-claude-push"],
  "env": { "IMAP_CLAUDE_PUSH_CONFIG": "~/.config/imap-claude-push/gmx.toml" }
}
```

```sh
IMAP_CLAUDE_PUSH_CONFIG=~/.config/imap-claude-push/gmx.toml uv run imap-claude-push check
claude --dangerously-load-development-channels server:imap-mail server:imap-mail-gmx
```

Store each password under its own keyring attribute (e.g. `service imap-claude-push-gmx`);
`secret-tool lookup` returns only one match.

A mail shows up in the session like this:

```
<channel source="imap-mail" sender="Erika Mustermann <erika@example.org>" fingerprint="…" signed_at="2026-12-03T14:00:00+00:00">
Text of the mail
</channel>
```

If the mail arrived encrypted, the event additionally carries `encrypted="true"`; if the
subject is signed (protected headers, as Thunderbird writes them), it appears as `subject`.

## Receiving encrypted mail

Mail of type `multipart/encrypted` is decrypted with `gpg --decrypt`. Only what then passes
the same checks as a signed mail is delivered – a mail that is merely encrypted, without a
signature, is dropped. So in Thunderbird choose "encrypt **and** sign".

The server runs without a terminal: the `gpg-agent` must already know the passphrase of the
private key or be able to ask for it with a graphical pinentry. With `decrypt = false` in
`[gpg]`, encrypted mail is dropped unread.

## Sending mail

With an `[smtp]` section in the configuration (see `config.example.toml`) the server offers
the `send_mail` tool (`to`, `cc`, `subject`, `body`, `encrypt`). The same from the command
line:

```sh
echo "Text" | uv run imap-claude-push send --to erika@example.org --subject "Hello"
#   --no-encrypt  sign only      --dry-run  print the mail instead of sending it
```

- Every mail is signed with your own key (`signing_key`, otherwise the private key matching
  the `from` address).
- By default the mail is encrypted to all recipients and additionally to your own key. If a
  recipient has no **confirmed** key, nothing is sent. Confirmed means: valid in the keyring
  (e.g. after `gpg --lsign-key`) or certified by Governikus for exactly that address.
- For encrypted mail the visible header only carries the subject `...`; the real subject is
  a protected header inside the encrypted part.
- Text only, no attachments, no Bcc. With `sent_folder`, a copy is stored in the sent folder
  via IMAP.
- The tool sends mail under your name. Claude Code asks for permission before the call – do
  not add `send_mail` to a blanket approval.
- The SMTP password comes from `[smtp] password_command`/`password` or the environment
  variable `IMAP_CLAUDE_PUSH_SMTP_PASSWORD`; otherwise the IMAP password is used. A generic
  `SMTP_PASSWORD` is deliberately ignored.

Notes:

- Events only arrive while the session is running; only mail arriving after the start is
  delivered. The mailbox is opened read-only, flags stay untouched.
- Channels require a claude.ai login or a Console API key. In Team and Enterprise
  organisations `channelsEnabled` must be switched on.
- The server deliberately negotiates MCP revision `2025-11-25` at most: Claude Code does not
  register servers that negotiate `2026-07-28` as a channel.
- If the channel is not registered, Claude Code discards the events without an error message.
- If `uv` is installed as a snap, child processes inherit `SNAP_NAME`, which makes
  `secret-tool` miss the keyring. The server strips these variables for `password_command`.

## Security

A channel is a way to put text directly in front of Claude. Therefore:

- **Allowlist instead of "anyone with an ID card".** The Governikus certification proves
  *who* someone is – not that this person may give instructions to your session. Without
  `allowed_fingerprints` the server does not start, unless you deliberately set
  `allow_any_governikus_key = true`.
- **Only signed content is passed on.** `Subject`, `From` and other outer headers are not
  signed in PGP/MIME and are discarded. `sender` is the user ID of the key certified by
  Governikus, not the `From` header.
- The certification is verified cryptographically and pinned to the full fingerprint of the
  Governikus key; revoked or expired certifications and user IDs do not count.
- Inline PGP (clearsign or ASCII armor in the text) is not supported.
- Decrypted text ends up in cleartext in the session and thus at the model provider;
  encryption only protects transport and storage on the mail server.
- Attachments are not transferred, only their names are listed.
