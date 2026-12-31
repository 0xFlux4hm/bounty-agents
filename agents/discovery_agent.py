"""Discovery agent — hidden paths, parameters and JS endpoint mining.

Built-in (no-tool) probes are deliberately bounded and read-only:
  * query-param extraction from every harvested URL
  * hidden-parameter differential probing (arjun-style, lightweight)
  * common sensitive-path probing with 404-baseline diffing
  * JS file fetching + regex endpoint/secret mining (LinkFinder-lite,
    mantra-style key spotting)
When the heavy tools (arjun / ffuf / dirsearch / kiterunner) are
installed they take over via the methodology command templates.
"""
from __future__ import annotations

import os
import re
from urllib.parse import parse_qsl, urlsplit

from agents.base import Agent
import tools.commands as cmds

# Common juicy paths (subset of the methodology extension list)
COMMON_PATHS = [
    "/.env", "/.git/config", "/.DS_Store", "/server-status",
    "/phpinfo.php", "/admin", "/admin/", "/backup", "/old",
    "/debug", "/config.php", "/backup.zip", "/db.sql", "/dump.sql",
    "/api", "/api/v1", "/actuator", "/console",
]

# Top hidden-parameter candidates (from the methodology + burp lists)
HIDDEN_PARAMS = [
    "debug", "test", "admin", "role", "isAdmin", "user_id", "userId",
    "id", "uid", "account", "token", "access_token", "api_key",
    "apikey", "callback", "url", "redirect", "return", "next",
    "continue", "dest", "goto", "target", "r", "u", "uri", "ref",
    "internal", "ip", "host", "port", "file", "path", "template",
    "page", "doc", "document", "folder", "root", "pg", "style",
    "preview", "view", "content", "data", "message", "type", "format",
]

JS_ENDPOINT_RE = re.compile(
    r'["\'](/(?:api|v[0-9]|admin|user|auth|api/v[0-9])[a-zA-Z0-9_/\-\.]*'
    r'(?:\?[^"\']{0,120})?)["\']')
SECRET_PATTERNS = [
    ("aws_key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("google_key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("private_key", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\."
                       r"[A-Za-z0-9_\-]{5,}")),
    ("generic_secret", re.compile(
        r"(?:api[_-]?key|secret|token|password|passwd|pwd)[\"'\s:=]{1,3}"
        r"[A-Za-z0-9_\-]{16,}", re.I)),
]


class DiscoveryAgent(Agent):
    name = "discovery"
    MAX_URLS_FOR_PARAM_PROBE = 80
    MAX_HOSTS_FOR_PATH_PROBE = 60
    MAX_JS_FILES = 150

    def run(self, **kwargs) -> dict:
        self._extract_params_from_urls()
        self._hidden_param_probe()
        self._path_probe()
        self._mine_js()
        self._heavy_tools()
        return self._summary(
            params=len(self.ctx.state.params()),
            urls=len(self.ctx.state.urls()))

    # -- 1. params from harvested URLs -----------------------------------

    def _extract_params_from_urls(self):
        n = 0
        for url in self.ctx.state.urls():
            for name, _ in parse_qsl(urlsplit(url).query):
                self.ctx.state.add_param(name, url, "GET", "url")
                n += 1
        self.log(f"extracted {n} GET parameters from URLs")

    # -- 2. hidden parameter differential probe -----------------------------

    def _learned_params(self):
        """Params discovered by previous runs (learn phase persisted them
        into workspace/<target>/learned/params.txt)."""
        path = os.path.join(self.ctx.workspace, "learned", "params.txt")
        try:
            with open(path, encoding="utf-8") as fh:
                return [l.strip() for l in fh if l.strip()][:200]
        except OSError:
            return []

    def _hidden_param_probe(self):
        """For parameterless URLs: append candidate params and diff the
        response against baseline. A status/length change means the param
        is consumed by the backend (arjun's technique, no arjun needed)."""
        if self.ctx.runner.has("arjun"):
            urls_file = "arjun-input.txt"
            path = f"{self.ctx.loot_dir}/{urls_file}"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(self.ctx.state.urls(with_params=False)))
            out = "arjun-hidden-params.txt"
            self.ctx.runner.run(
                cmds.cmd_arjun_bulk(urls_file, out), timeout=1800,
                out_file=out)
            return
        candidates = list(HIDDEN_PARAMS) + self._learned_params()
        # skip known-blocked URLs: param-probing a 403/401 endpoint wastes
        # budget AND each hit re-triggers the WAF cooldown, which then
        # slows every other request to the host
        targets = [u for u in self.ctx.state.urls(with_params=False)
                   if self.ctx.state.url_status(u) not in (401, 403)
                   ][:self.MAX_URLS_FOR_PARAM_PROBE]
        discovered = 0
        from urllib.parse import urlsplit
        for url in targets:
            host = urlsplit(url).hostname or ""
            blocked_before = (self.ctx.client.host_state.get(host)
                              or {}).get("blocked", 0)
            base = self.ctx.client.get(url, label="param-baseline")
            if base is None:
                continue
            base_sig = (base.status_code, len(base.text or ""))
            for name in candidates:
                # WAF engaged on this host during our probing -> stop
                # hammering the remaining candidates for this URL
                st = self.ctx.client.host_state.get(host) or {}
                if st.get("blocked", 0) > blocked_before:
                    self.log(f"  [waf] {host} engaged during param "
                             "probing — moving on")
                    break
                probe_url = f"{url}{'&' if '?' in url else '?'}{name}=bhprobe"
                try:
                    resp = self.ctx.client.get(probe_url,
                                              label=f"param-probe:{name}")
                except Exception:  # noqa: BLE001
                    continue
                if resp is None:
                    continue
                st = self.ctx.client.host_state.get(host) or {}
                if st.get("blocked", 0) > blocked_before:
                    break
                sig = (resp.status_code, len(resp.text or ""))
                if sig != base_sig:
                    self.ctx.state.add_param(name, probe_url, "GET", "diff")
                    discovered += 1
        self.log(f"hidden-param probe: {discovered} candidate parameters")

    # -- 3. sensitive path probing -----------------------------------------

    def _path_probe(self):
        if self.ctx.runner.has("dirsearch"):
            seeds = self._root_urls()[:5]
            for url in seeds:
                out = f"dirsearch-{urlsplit(url).hostname}.txt".replace(
                    "://", "_")
                self.ctx.runner.run(
                    cmds.cmd_dirsearch(url, None, out,
                                       cmds.wordlist(
                                           self.ctx.config.wordlists,
                                           "content",
                                           "~/SecLists/Discovery/"
                                           "Web-Content/combined_words.txt")),
                    timeout=1800, out_file=out)
            return
        roots = self._root_urls()[:self.MAX_HOSTS_FOR_PATH_PROBE]
        hits = soft404s = 0
        for root in roots:
            # VERIFY METHOD (methodology doctrine): baseline a known-
            # nonexistent path first. SPA catch-alls return 200 + the
            # root document for ANY path — without the baseline, every
            # probe "hits" and the state fills with junk URLs.
            ghost = root.rstrip("/") + "/bh-nonexistent-404check"
            try:
                base = self.ctx.client.get(ghost, label="path-baseline")
            except Exception:  # noqa: BLE001
                base = None
            if base is None:
                continue        # host unreachable/blocked — skip probing
            baseline = (base.status_code, len(base.text or ""))
            for path in COMMON_PATHS:
                url = root.rstrip("/") + path
                try:
                    resp = self.ctx.client.get(url, label=f"path:{path}")
                except Exception:  # noqa: BLE001
                    continue
                if resp is None:
                    continue
                sig = (resp.status_code, len(resp.text or ""))
                if sig == baseline or resp.status_code == 404:
                    soft404s += 1     # catch-all junk — record nothing
                    continue
                if resp.status_code == 200 and sig != baseline:
                    self.ctx.state.add_url(url, "path-probe",
                                           status=200,
                                           note="verified distinct 200 "
                                                "(differs from baseline)")
                    hits += 1
        self.log(f"path probing: {hits} verified hits "
                 f"({soft404s} soft-404s suppressed)")

    def _root_urls(self):
        roots = set()
        for url in self.ctx.state.urls():
            parts = urlsplit(url)
            roots.add(f"{parts.scheme}://{parts.netloc}/")
        return sorted(roots)

    # -- 4. JS mining ------------------------------------------------------

    def _mine_js(self):
        js_urls = [u for u in self.ctx.state.urls()
                   if u.split("?")[0].endswith(".js")][:self.MAX_JS_FILES]
        if self.ctx.runner.has("katana"):
            pass  # katana crawl handled in recon; direct JS fetch below
        secrets_found, endpoints_found = 0, 0
        for url in js_urls:
            try:
                resp = self.ctx.client.get(url, label="js-fetch")
            except Exception:  # noqa: BLE001
                continue
            if resp is None:
                continue
            body = self.ctx.client.body_of(resp, 400000)
            for secret_type, pattern in SECRET_PATTERNS:
                for match in pattern.findall(body):
                    self._record_secret(secret_type, url, match)
                    secrets_found += 1
            for endpoint in JS_ENDPOINT_RE.findall(body):
                host = urlsplit(url).netloc
                full = f"https://{host}{endpoint}"
                if self.ctx.scope.check_url(full)[0]:
                    self.ctx.state.add_url(full, "js-mined")
                    endpoints_found += 1
        self.log(f"JS mining: {endpoints_found} endpoints, "
                 f"{secrets_found} secret candidates")

    def _record_secret(self, secret_type, url, match):
        from core.state import Finding
        snippet = str(match)[:120]
        self.ctx.state.add_finding(Finding(
            vuln_type="info_disclosure", url=url,
            param="js-source", payload="",
            evidence=f"{secret_type} pattern match: {snippet}…",
            severity="low", confidence="low", status="new"))
        self.log(f"  [secret?] {secret_type} in {url}")

    # -- 5. heavy tools ----------------------------------------------------

    def _heavy_tools(self):
        """Run the methodology's heavy discovery tools when available."""
        if self.ctx.runner.has("ffuf") and self._root_urls():
            wl = cmds.wordlist(self.ctx.config.wordlists, "content", "")
            if os.path.isfile(os.path.expanduser(wl)):
                for root in self._root_urls()[:3]:
                    host = urlsplit(root).hostname.replace(".", "_")
                    out = f"ffuf-dirs-{host}.csv"
                    self.ctx.runner.run(
                        cmds.cmd_ffuf_dirs(root, wl, out), timeout=1800,
                        out_file=out)
        if self.ctx.runner.has("arjun"):
            for url in self.ctx.state.urls(with_params=True)[:20]:
                out = f"arjun-{abs(hash(url)) % 99999}.txt"
                self.ctx.runner.run(cmds.cmd_arjun(url, out), timeout=600,
                                    out_file=out)
