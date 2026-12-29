"""CAPTCHA solving integration.

Providers:
  * disabled    — default: solving is off (policy gate)
  * twocaptcha  — real 2captcha HTTP API adapter (image + reCAPTCHA/hCaptcha)
  * manual      - the browser agent pauses and a human types the answer

The policy gate lives in config (policy.allow_captcha_solving). Note that
many bug bounty programs prohibit automated CAPTCHA circumvention even on
in-scope assets — check the program policy before enabling this.
"""
from __future__ import annotations

import base64
import time
from typing import Optional


class Solver:
    name = "base"

    def solve_image(self, image_bytes: bytes) -> Optional[str]:
        raise NotImplementedError

    def solve_recaptcha(self, page_url: str, sitekey: str) -> Optional[str]:
        raise NotImplementedError


class DisabledSolver(Solver):
    name = "disabled"

    def __init__(self, reason="captcha solving disabled by policy"):
        self.reason = reason

    def solve_image(self, image_bytes):
        print(f"    [captcha] {self.reason}")
        return None

    def solve_recaptcha(self, page_url, sitekey):
        print(f"    [captcha] {self.reason}")
        return None


class TwoCaptchaSolver(Solver):
    """2captcha.com API adapter (you need an API key + credit)."""
    name = "twocaptcha"
    POLL_INTERVAL = 5
    MAX_WAIT = 180

    def __init__(self, api_key: str):
        self.api_key = api_key

    def _submit(self, params) -> Optional[str]:
        import requests
        try:
            resp = requests.post(
                "https://2captcha.com/in.php",
                data=params, timeout=30)
            body = resp.json()
        except Exception as exc:  # noqa: BLE001
            print(f"    [captcha] submit failed: {exc}")
            return None
        if body.get("status") != 1:
            print(f"    [captcha] submit error: {body}")
            return None
        return body["request"]       # captcha id

    def _poll(self, captcha_id) -> Optional[str]:
        import requests
        deadline = time.time() + self.MAX_WAIT
        while time.time() < deadline:
            time.sleep(self.POLL_INTERVAL)
            try:
                resp = requests.get(
                    "https://2captcha.com/res.php",
                    params={"key": self.api_key, "action": "get",
                            "id": captcha_id}, timeout=30)
                body = resp.json()
            except Exception:  # noqa: BLE001
                continue
            if body.get("status") == 1:
                return body["request"]
            if body.get("request") != "CAPCHA_NOT_READY":
                print(f"    [captcha] poll error: {body}")
                return None
        return None

    def solve_image(self, image_bytes: bytes) -> Optional[str]:
        b64 = base64.b64encode(image_bytes).decode()
        captcha_id = self._submit({
            "key": self.api_key, "method": "base64", "body": b64,
            "json": 1})
        return self._poll(captcha_id) if captcha_id else None

    def solve_recaptcha(self, page_url: str, sitekey: str):
        captcha_id = self._submit({
            "key": self.api_key, "method": "userrecaptcha",
            "googlekey": sitekey, "pageurl": page_url, "json": 1})
        return self._poll(captcha_id) if captcha_id else None


class ManualSolver(Solver):
    """Pause and let the operator solve it."""
    name = "manual"

    def _prompt(self) -> Optional[str]:
        try:
            return input("    [captcha] solve the CAPTCHA in the browser "
                         "window, then type the answer here: ").strip()
        except EOFError:
            return None

    def solve_image(self, image_bytes):
        return self._prompt()

    def solve_recaptcha(self, page_url, sitekey):
        print(f"    [captcha] reCAPTCHA on {page_url} — "
              "solve it in the browser window.")
        return self._prompt()


def build_solver(captcha_cfg: dict, policy) -> Solver:
    """Factory honouring the policy gate."""
    if not policy.allow_captcha_solving:
        return DisabledSolver()
    provider = (captcha_cfg or {}).get("provider", "disabled")
    if provider == "twocaptcha":
        key = (captcha_cfg or {}).get("twocaptcha_api_key", "")
        if not key:
            return DisabledSolver("twocaptcha configured but api_key empty")
        return TwoCaptchaSolver(key)
    if provider == "manual":
        return ManualSolver()
    return DisabledSolver("unknown captcha provider")
