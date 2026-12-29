"""Auth agent — autonomous account creation + login + session capture.

Flow (two accounts — the IDOR phase needs an attacker/victim pair you own):
  1. Playwright opens the register URL (config.auth.register_url)
  2. Fills email/password fields (generic selectors, with heuristics)
  3. If a CAPTCHA is detected -> solver (policy-gated) handles it
  4. Submits and waits
  5. Mailbox (IMAP or manual) retrieves the confirmation link/OTP
  6. Visits the confirmation link; captures cookies + storage state
  7. Session is stored with label 'attacker'; a second account is
     registered via plus-addressing (you+victim@…) with label 'victim'

Requires: pip install playwright && playwright install chromium
Creates ONLY accounts you own, on authorized targets. The policy gate
(allow_auto_registration) is respected first. If the program only allows
one account, set auth.max_accounts: 1 — the IDOR phase will then skip.
"""
from __future__ import annotations

import time

from agents.base import Agent
from integrations.captcha import build_solver
from integrations.mailbox import build_mailbox

EMAIL_SELECTORS = [
    "input[type=email]", "input[name*=email i]", "input[id*=email i]",
    "input[autocomplete=email]", "input[name*=user i]",
]
PASSWORD_SELECTORS = [
    "input[type=password]", "input[name*=pass i]",
    "input[id*=pass i]", "input[autocomplete*=password i]",
]
CAPTCHA_HINTS = [
    "iframe[src*=recaptcha]", "iframe[src*=hcaptcha]",
    "div[class*=captcha i]", "img[class*=captcha i]",
    "iframe[title*=challenge i]",
]


class AuthAgent(Agent):
    name = "auth"

    def run(self, **kwargs) -> dict:
        cfg = self.ctx.config
        if not cfg.policy.allow_auto_registration:
            self.log("auto-registration disabled by policy — skipped")
            return self._fail("disabled by policy")
        auth = cfg.auth or {}
        register_url = auth.get("register_url", "")
        if not register_url:
            self.log("auth.register_url not configured — skipped "
                     "(fill the `auth:` section of config.yaml)")
            return self._fail("no register_url")

        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.log("playwright not installed — "
                     "pip install playwright && playwright install chromium")
            return self._fail("playwright missing")

        self.mailbox = build_mailbox(cfg.mailbox)
        self.solver = build_solver(cfg.captcha, cfg.policy)

        email = auth.get("test_email", "")
        password = auth.get("test_password", "BH-test!123456")
        if not email:
            return self._fail("auth.test_email not set — use an address "
                              "you control (mailbox must reach it)")

        max_accounts = int(auth.get("max_accounts", 2))
        # plus-addressing (the methodology's my.email+123@ trick) gives the
        # second, victim-labelled account on the same mailbox
        local, sep, domain = email.partition("@")
        victim_email = f"{local}+victim@{domain}" if domain else email
        wanted = [("attacker", email)]
        if max_accounts >= 2:
            wanted.append(("victim", victim_email))

        created = []
        try:
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                for label, acct_email in wanted:
                    existing = [s for s in self.ctx.state.sessions()
                                if s["label"] == label]
                    if existing:            # resume: keep prior session
                        created.append(existing[0]["email"])
                        continue
                    context = browser.new_context()
                    page = context.new_page()
                    ok = self._register(page, register_url, acct_email,
                                        password)
                    if ok:
                        link = self.mailbox.wait_confirmation_link(
                            acct_email, 10)
                        if link and self.ctx.scope.check_url(link)[0]:
                            try:
                                page.goto(link,
                                           wait_until="domcontentloaded")
                            except Exception:  # noqa: BLE001
                                pass
                    state = context.storage_state()
                    if ok:
                        self.ctx.state.save_session(
                            cfg.root_domain, acct_email, label, {
                                "cookies": {c["name"]: c["value"]
                                            for c in
                                            state.get("cookies", [])},
                                "origins": state.get("origins", []),
                                "storage_state": state})
                        created.append(acct_email)
                        self.log(f"account '{label}' ready: {acct_email}")
                    else:
                        self.log(f"account '{label}' registration failed"
                                 + ("" if label == "attacker" else
                                   " — IDOR phase will skip without it"))
                    context.close()
                browser.close()
        except Exception as exc:  # noqa: BLE001
            return self._fail(f"browser error: {exc}")

        self.log(f"accounts ready: {created}")
        return self._summary(accounts=created)

    # ------------------------------------------------------------------

    def _register(self, page, register_url, email, password) -> bool:
        try:
            page.goto(register_url, wait_until="domcontentloaded",
                      timeout=30000)
        except Exception as exc:  # noqa: BLE001
            self.log(f"could not open register page: {exc}")
            return False
        time.sleep(1.5)

        email_input = self._first_visible(page, EMAIL_SELECTORS)
        pass_input = self._first_visible(page, PASSWORD_SELECTORS)
        if email_input is None or pass_input is None:
            self.log("register form fields not found "
                     "(selectors may need per-site tuning)")
            return False
        try:
            email_input.fill(email)
            pass_input.fill(password)
        except Exception as exc:  # noqa: BLE001
            self.log(f"fill failed: {exc}")
            return False

        self._handle_captcha(page, register_url)

        # username field sometimes exists alongside
        try:
            for sel in ("input[name*=username i]", "input[id*=username i]"):
                loc = page.locator(sel)
                if loc.count() and loc.first.is_visible():
                    loc.first.fill(email.split("@")[0] + str(
                        int(time.time()) % 1000))
                    break
        except Exception:  # noqa: BLE001
            pass

        try:
            for sel in ("button[type=submit]", "input[type=submit]",
                        "button:has-text('Sign')", "button:has-text("
                        "'Register')", "button:has-text('Create')",
                        "button:has-text('注册')"):
                loc = page.locator(sel)
                if loc.count():
                    loc.first.click(timeout=5000)
                    break
        except Exception as exc:  # noqa: BLE001
            self.log(f"submit failed: {exc}")
            return False
        try:
            page.wait_for_load_state("domcontentloaded", timeout=20000)
        except Exception:  # noqa: BLE001
            pass
        return True

    def _first_visible(self, page, selectors):
        for sel in selectors:
            try:
                loc = page.locator(sel)
                if loc.count() and loc.first.is_visible():
                    return loc.first
            except Exception:  # noqa: BLE001
                continue
        return None

    def _handle_captcha(self, page, page_url):
        """If a CAPTCHA widget is present, route it through the solver."""
        detected = None
        for sel in CAPTCHA_HINTS:
            try:
                if page.locator(sel).count():
                    detected = sel
                    break
            except Exception:  # noqa: BLE001
                continue
        if not detected:
            return
        self.log(f"CAPTCHA detected ({detected}) — engaging solver")
        try:
            sitekey_el = page.locator(
                "[data-sitekey], .g-recaptcha, .h-captcha").first
            sitekey = sitekey_el.get_attribute("data-sitekey") or ""
        except Exception:  # noqa: BLE001
            sitekey = ""
        answer = self.solver.solve_recaptcha(page_url, sitekey) \
            if sitekey else self.solver.solve_image(b"")
        if answer and sitekey:
            try:
                page.evaluate(
                    "document.getElementById('g-recaptcha-response')"
                    ".value=arguments[0]", answer)
            except Exception:  # noqa: BLE001
                pass
        elif answer and not sitekey:
            # text CAPTCHA input, best effort
            try:
                page.locator("input[name*=captcha i]").first.fill(answer)
            except Exception:  # noqa: BLE001
                pass
