"""Watch an IMAP mailbox with IDLE and hand new messages to a callback."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable

from imapclient import IMAPClient

from .config import ImapConfig

log = logging.getLogger(__name__)

IDLE_RENEW_SECONDS = 25 * 60  # RFC 2177: renew IDLE at least every 29 minutes
IDLE_CHECK_SECONDS = 60
POLL_SECONDS = 60  # fallback for servers without IDLE


def connect(cfg: ImapConfig) -> IMAPClient:
    client = IMAPClient(cfg.host, port=cfg.port, ssl=True, timeout=120)
    client.login(cfg.username, cfg.password)
    return client


def watch(cfg: ImapConfig, on_message: Callable[[int, bytes], None]) -> None:
    """Runs forever; reconnects with backoff on errors.

    Only messages arriving after the start are delivered. The mailbox is opened
    read-only, so no flags (e.g. \\Seen) are changed.
    """
    last_uid: int | None = None
    uidvalidity: int | None = None
    backoff = 5
    while True:
        try:
            client = connect(cfg)
            try:
                info = client.select_folder(cfg.folder, readonly=True)
                if last_uid is None or info.get(b"UIDVALIDITY") != uidvalidity:
                    uidvalidity = info.get(b"UIDVALIDITY")
                    last_uid = int(info[b"UIDNEXT"]) - 1
                use_idle = client.has_capability("IDLE")
                log.info(
                    "connected to %s, folder %s, %s, from UID %d",
                    cfg.host, cfg.folder, "IDLE" if use_idle else "polling", last_uid + 1,
                )
                backoff = 5
                while True:
                    last_uid = _fetch_new(client, cfg, last_uid, on_message)
                    if use_idle:
                        _idle(client)
                    else:
                        time.sleep(POLL_SECONDS)
                        client.noop()
            finally:
                try:
                    client.logout()
                except Exception:
                    pass
        except Exception as exc:  # network, login, protocol: reconnect
            log.warning("IMAP error: %s – retrying in %d s", exc, backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2, 300)


def _idle(client: IMAPClient) -> None:
    client.idle()
    try:
        deadline = time.monotonic() + IDLE_RENEW_SECONDS
        while time.monotonic() < deadline:
            if client.idle_check(timeout=IDLE_CHECK_SECONDS):
                break
    finally:
        client.idle_done()


def _fetch_new(
    client: IMAPClient, cfg: ImapConfig, last_uid: int, on_message: Callable[[int, bytes], None]
) -> int:
    # "n:*" always returns at least the highest UID, even if it is lower than n.
    uids = sorted(u for u in client.search(["UID", f"{last_uid + 1}:*"]) if u > last_uid)
    for uid in uids:
        size = client.fetch([uid], ["RFC822.SIZE"]).get(uid, {}).get(b"RFC822.SIZE", 0)
        if size > cfg.max_message_bytes:
            log.info("UID %d skipped: %d bytes is too large", uid, size)
        else:
            raw = client.fetch([uid], ["BODY.PEEK[]"]).get(uid, {}).get(b"BODY[]")
            if raw:
                try:
                    on_message(uid, raw)
                except Exception:
                    log.exception("processing UID %d failed", uid)
        last_uid = uid
    return last_uid
