"""Mailbox integration — confirmation links / OTP for account automation.

Providers:
  * manual  — prints the address and waits for you to paste the link
              (zero-config default; works with any webmail you own)
  * imap    — real IMAP polling (catch-all domain strongly recommended)

Registration with YOUR OWN addresses on an authorized program only.
"""
from __future__ import annotations

import email as email_lib
import imaplib
import re
import time
from typing import Optional

LINK_RE = re.compile(r'https?://[^\s<>"\']+', re.I)


class Mailbox:
    def wait_confirmation_link(self, address, timeout_min=10):
        raise NotImplementedError

    def recent_links(self, address):
        raise NotImplementedError


class ManualMailbox(Mailbox):
    name = "manual"

    def wait_confirmation_link(self, address, timeout_min=10):
        try:
            print(f"    [mailbox] waiting for confirmation email to "
                  f"{address} (timeout {timeout_min}m)")
            return input(
                "    [mailbox] open your inbox, click/copy the "
                "confirmation link URL and paste it here: ").strip()
        except EOFError:
            return None

    def recent_links(self, address):
        return []


class IMAPMailbox(Mailbox):
    name = "imap"

    def __init__(self, host, port, user, password, folder="INBOX",
                 poll_seconds=15):
        self.host, self.port = host, int(port or 993)
        self.user, self.password = user, password
        self.folder = folder or "INBOX"
        self.poll_seconds = int(poll_seconds)

    def _connect(self):
        return imaplib.IMAP4_SSL(self.host, self.port)

    def _fetch_links(self, conn, address):
        links = []
        status, data = conn.search(
            None, f'(TO "{address}" UNSEEN)')
        if status != "OK" or not data or not data[0]:
            return links
        for num in data[0].split():
            st, msg_data = conn.fetch(num, "(RFC822)")
            if st != "OK":
                continue
            raw = msg_data[0][1]
            msg = email_lib.message_from_bytes(raw)
            body = ""
            if msg.is_multipart():
                for part in msg.walk():
                    if part.get_content_type() in ("text/plain", "text/html"):
                        payload = part.get_payload(decode=True)
                        if payload:
                            body += payload.decode(
                                errors="replace")
            else:
                payload = msg.get_payload(decode=True)
                if payload:
                    body = body = payload.decode(errors="replace")
            links.extend(LINK_RE.findall(body))
            conn.store(num, "+FLAGS", "\\Seen")
        return links

    def wait_confirmation_link(self, address, timeout_min=10):
        deadline = time.time() + timeout_min * 60
        while time.time() < deadline:
            try:
                conn = self._connect()
                conn.login(self.user, self.password)
                conn.select(self.folder)
                links = self._fetch_links(conn, address)
                try:
                    conn.logout()
                except Exception:  # noqa: BLE001
                    pass
                # prefer links that look like verification endpoints
                ranked = sorted(
                    links, key=lambda u: 0 if re.search(
                        r"verif|confirm|activate|token|reset", u, re.I)
                    else 1)
                if ranked:
                    return ranked[0]
            except Exception as exc:  # noqa: BLE001
                print(f"    [mailbox] IMAP error: {exc}")
            time.sleep(self.poll_seconds)
        return None

    def recent_links(self, address):
        try:
            conn = self._connect()
            conn.login(self.user, self.password)
            conn.select(self.folder)
            return self._fetch_links(conn, address)
        except Exception as exc:  # noqa: BLE001
            print(f"    [mailbox] IMAP error: {exc}")
            return []


def build_mailbox(mailbox_cfg: dict) -> Mailbox:
    cfg = mailbox_cfg or {}
    if cfg.get("provider") == "imap":
        return IMAPMailbox(
            cfg.get("imap_host", ""), cfg.get("imap_port", 993),
            cfg.get("imap_user", ""), cfg.get("imap_password", ""),
            cfg.get("folder", "INBOX"))
    return ManualMailbox()
