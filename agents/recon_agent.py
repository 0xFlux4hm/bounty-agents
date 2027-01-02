"""Recon agent — subdomain enumeration, live filtering, URL harvesting.

Sources, in order of preference (tools are used only when installed):
  1. subfinder / sublist3r (external tools, methodology commands)
  2. crt.sh passive certificate transparency (built-in, no auth)
  3. httpx for live filtering (fallback: bounded HEAD probes)
  4. waymore / gau for archived URLs (fallback: bounded crawl of seeds)

Everything discovered is scope-filtered before it enters the state DB.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

from agents.base import Agent
import tools.commands as cmds

CRTSH_URL = "https://crt.sh/?q=%.{d}&output=json"
CDX_URL = ("https://web.archive.org/cdx/search/cdx"
           "?url={q}&matchType=domain&output=json&collapse=urlkey"
           "&limit={limit}")     # no statuscode filter: lighter for CDX,
                                  # whose rate limiter (429) penalizes
                                  # server-side filtering hard
OTX_URL = ("https://otx.alienvault.com/api/v1/indicators/domain/{d}"
           "/url_list?limit=500&page={p}")
URLSCAN_URL = "https://urlscan.io/api/v1/search/?q=domain:{d}&size=100"
MAX_FALLBACK_PROBE_HOSTS = 100          # bounded when httpx is missing
HREF_RE = re.compile(r'(?:href|src|action)\s*=\s*["\']([^"\'#]+)["\']', re.I)

# Passive providers allowlist lives in core/scope.py — single source of
# truth shared by the subprocess gate and this client.
from core.scope import PASSIVE_PROVIDERS  # noqa: E402  (constant import)

# Subdomain takeover: CNAME targets that are take-over-able when the
# origin service is unclaimed, with their signature error strings.
TAKEOVER_SIGNATURES = {
    "herokuapp.com": "no such app",
    "herokucdn.com": "no such app",
    "azurewebsites.net": "404 web site not found",
    "cloudfront.net": "error: the request could not be satisfied",
    "github.io": "there isn't a github pages site here",
    "wordpress.com": "do you want to register",
    "shopify.com": "sorry, this shop is currently unavailable",
    "fastly.net": "fastly error: unknown domain",
    "pantheon.io": "the gods are wise",
    "zendesk.com": "help center closed",
    "teamwork.com": "oops - not found",
    "helpscoutdocs.com": "no help here",
    "readme.io": "this readme does not exist",
    "netlify.app": "site not found",
    "vercel.app": "the deployment could not be found",
    "webflow.io": "the page you are looking for doesn't exist",
    "wpengine.com": "the site you were looking for",
    "squarespace.com": "domain not claimed",
    "cargo.site": "404 not found",
}


def match_takeover_provider(cname: str):
    """Map a CNAME target to its takeover signature, if any."""
    cname = (cname or "").strip().rstrip(".").lower()
    for provider in TAKEOVER_SIGNATURES:
        if cname == provider or cname.endswith("." + provider):
            return provider, TAKEOVER_SIGNATURES[provider]
    return None, None


class ReconAgent(Agent):
    name = "recon"

    def run(self, **kwargs) -> dict:
        root = self.ctx.config.root_domain
        self.log(f"starting recon on {root}")

        # 1) passive subdomain enumeration ----------------------------
        found = set()
        found |= self._enum_subfinder(root)
        found |= self._enum_sublist3r(root)
        if self.ctx.config.recon.use_crtsh:
            found |= self._enum_crtsh(root)

        new_subs = 0
        for host in sorted(found):
            ok, _ = self.ctx.scope.check_host(host)
            if not ok:
                continue
            before = len(self.ctx.state.subdomains())
            self.ctx.state.add_subdomain(host, "recon")
            if len(self.ctx.state.subdomains()) > before:
                new_subs += 1
        self.log(f"subdomains: {len(self.ctx.state.subdomains())} total, "
                 f"{new_subs} new (scope-filtered)")

        # 2) optional subdomain fuzzing (adminFUZZ patterns) -----------
        if self.ctx.config.recon.subdomain_fuzz:
            self._fuzz_subdomains(root)

        # 3) live filtering ----------------------------------------------
        live = self._filter_live()
        self.log(f"live web roots: {len(live)}")

        # 3b) subdomain takeover check (DNS-only unless CNAME matches) --
        self._takeover_check()

        # 4) URL harvesting -------------------------------------------------
        self._harvest_urls(root, live)
        total_urls = len(self.ctx.state.urls())
        self.log(f"collected URLs: {total_urls} "
                 f"({len(self.ctx.state.urls(with_params=True))} parameterized)")

        return self._summary(new_subdomains=new_subs,
                             live_hosts=len(live), urls=total_urls)

    # -- subdomain sources ----------------------------------------------

    def _enum_subfinder(self, root):
        if not self.ctx.runner.has("subfinder"):
            return set()
        out = "subfinder.txt"
        result = self.ctx.runner.run(
            cmds.cmd_subfinder(root, out), timeout=600, out_file=out)
        return self._hosts_from_file(out)

    def _enum_sublist3r(self, root):
        if not self.ctx.runner.has("sublist3r"):
            return set()
        out = "sublist3r.txt"
        self.ctx.runner.run(
            cmds.cmd_sublist3r(root, out), timeout=900, out_file=out)
        return self._hosts_from_file(out)

    def _enum_crtsh(self, root):
        """crt.sh certificate transparency (passive, no auth).

        Uses the passive-source client (fixed provider allowlist), NOT the
        scope-gated target client — crt.sh is a data provider, not a target.
        """
        hosts = set()
        if self.ctx.config.dry_run:
            print(f"    [dry-run] GET {CRTSH_URL.format(d=root)} "
                  f"(passive source: crt.sh)")
            return hosts
        # mechanical allowlist check: this request bypasses the target
        # scope gate, so the destination must be in PASSIVE_PROVIDERS
        from urllib.parse import urlsplit
        dest_host = urlsplit(CRTSH_URL).hostname
        if dest_host not in PASSIVE_PROVIDERS:
            self.log(f"passive-source host {dest_host!r} not in "
                     "PASSIVE_PROVIDERS allowlist — refusing")
            return hosts
        try:
            import requests
            resp = requests.get(CRTSH_URL.format(d=root), timeout=60,
                                headers={"User-Agent": "bounty-agents/1.0"})
        except Exception as exc:  # noqa: BLE001
            self.log(f"crt.sh unreachable ({exc}); skipping CT source")
            return hosts
        if resp.status_code != 200:
            self.log("crt.sh unavailable; skipping CT source")
            return hosts
        try:
            records = json.loads(resp.text)
            for rec in records:
                for entry in rec.get("name_value", "").split("\n"):
                    name = entry.strip().lstrip("*.").lower()
                    if name:
                        hosts.add(name)
        except (json.JSONDecodeError, TypeError):
            pass
        return hosts

    def _hosts_from_file(self, out_file):
        """Tool outputs vary (bare hosts / ffuf CSV rows with URL
        columns / plain lines) — extract hostnames from BOTH forms."""
        import re as _re
        path = f"{self.ctx.loot_dir}/{out_file}"
        hosts = set()
        url_re = _re.compile(r"https?://([A-Za-z0-9._:-]+)")
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    # URLs embedded in CSV rows / JSON / plain lines
                    for m in url_re.finditer(line):
                        h = m.group(1).split(":")[0].lower().rstrip(".")
                        if h and "." in h:
                            hosts.add(h)
                    # bare-host lines
                    host = line.strip().lower().rstrip(".")
                    if host and "." in host and "," not in host \
                            and " " not in host:
                        hosts.add(host)
        except FileNotFoundError:
            pass
        return hosts

    def _fuzz_subdomains(self, root):
        """Pure-Python DNS subdomain fuzz — no ffuf required (Termux path).
        1. Wildcard check: a garbage name must NOT resolve, else DNS-based
           enumeration is meaningless for this zone (honest bail).
        2. Environment-suffix combos: observed service prefixes x common
           environment suffixes — the admin-panel-saas/-vj pattern says
           this zone replicates services per environment; more suffixes
           (stg/test/dev/uat/...) almost certainly exist.
        3. Optional wordlist pass (threaded resolver) when a megalist is
           configured.
        DNS queries go to the recursive resolver (T0-class), never HTTP.
        """
        import os
        import socket
        from concurrent.futures import ThreadPoolExecutor

        def resolves(name):
            try:
                return bool(socket.getaddrinfo(name, 443))
            except (socket.gaierror, OSError):
                return False

        def resolves_via_doh(name):
            """Independent second vantage point. A local-resolver
            positive is NOT proof (cloud/carrier resolvers return
            phantom answers); only a DoH-confirmed record counts."""
            import requests as _rq
            for url, hdrs in (
                (f"https://dns.google/resolve?name={name}&type=A", {}),
                (f"https://cloudflare-dns.com/dns-query?name={name}"
                 f"&type=A", {"accept": "application/dns-json"}),
            ):
                try:
                    resp = _rq.get(url, headers=hdrs, timeout=20)
                    data = json.loads(resp.text)
                    if data.get("Status") == 0 and data.get("Answer"):
                        return True
                    if data.get("Status") == 0:
                        continue       # empty answer: try next resolver
                    return False       # NXDOMAIN confirmed
                except Exception:     # noqa: BLE001 — try next resolver
                    continue
            return False

        garbage = f"zzqxvbnm-no-such-host-9182.{root}"
        if resolves(garbage):
            self.log(f"wildcard DNS on *.{root} — DNS-based enumeration "
                     "meaningless for this zone; fuzz skipped")
            return

        ENV_SUFFIXES = (
            "saas", "vj", "stg", "staging", "stage", "test", "tst",
            "dev", "uat", "int", "internal", "preprod", "prod", "qa",
            "sbx", "sandbox", "beta", "demo", "old", "eu", "us",
            "v1", "v2", "v3", "2", "3", "01", "02",
        )
        KNOWN_ENVS = set(ENV_SUFFIXES)

        # observed service prefixes: strip trailing env tokens
        bases = set()
        for sub in self.ctx.state.subdomains():
            if not sub.endswith("." + root):
                continue
            head = sub[: -(len(root) + 1)]
            tokens = head.split("-")
            while tokens and tokens[-1] in KNOWN_ENVS and \
                    len(tokens) > 1:
                tokens.pop()
            base = "-".join(tokens)
            if base:
                bases.add(base)

        candidates = set()
        for base in bases:
            for sfx in ENV_SUFFIXES:
                # FQDNs under the target zone — a bare "api.dev" resolves
                # as a real third-party internet domain (verified the
                # hard way: 14 phantom "hosts" that were foreign domains)
                candidates.add(f"{base}-{sfx}.{root}")
                candidates.add(f"{base}.{sfx}.{root}")

        found = []
        rejected = []       # local positives the DoH check refuted

        def try_resolve(name):
            if not resolves(name):
                return None
            # verify method: independent resolver must agree
            if not resolves_via_doh(name):
                rejected.append(name)
                return None
            return name

        with ThreadPoolExecutor(max_workers=40) as pool:
            for name in pool.map(try_resolve, sorted(candidates)):
                if name:
                    found.append(name)

        # optional wordlist pass (megalist) — threaded, progress-logged.
        # Paths resolve relative to the PROJECT ROOT (where run.py
        # lives), never the launch directory — a relative
        # "loot/wordlist.txt" silently vanished when the run was
        # started from ~ or anywhere else (this exact bug ate the
        # megalist pass on the first Termux run).
        project_root = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        wl = cmds.wordlist(self.ctx.config.wordlists,
                           "subdomain_megalist", "")
        wl = os.path.expanduser(str(wl)) if wl else ""
        if wl and not os.path.isabs(wl):
            if os.path.isfile(os.path.join(project_root, wl)):
                wl = os.path.join(project_root, wl)
        # DEFAULT LOCATION fallback: even with no wordlists entry in
        # config, a megalist at <repo>/loot/subdomain_megalist.txt is
        # used (three Termux runs silently skipped the pass because the
        # config had no wordlists section at all — misconfiguration
        # should not silently disable a phase)
        if not (wl and os.path.isfile(wl)):
            default_wl = os.path.join(project_root, "loot",
                                      "subdomain_megalist.txt")
            if os.path.isfile(default_wl):
                wl = default_wl
                self.log("  [fuzz] no wordlists.subdomain_megalist in "
                         "config — using default loot/"
                         "subdomain_megalist.txt")
        if wl and os.path.isfile(wl):
            try:
                with open(wl, encoding="utf-8", errors="replace") as fh:
                    words = [w.strip() for w in fh if w.strip()]
            except OSError:
                words = []
            self.log(f"DNS wordlist pass: {len(words)} candidate names "
                     "(threaded resolver — minutes on mobile)")
            attempted = 0
            batch = 5000
            with ThreadPoolExecutor(max_workers=40) as pool:
                for name in pool.map(try_resolve,
                                     (f"{w}.{root}" for w in words)):
                    attempted += 1
                    if attempted % batch == 0:
                        self.log(f"  dns pass: {attempted}/{len(words)} "
                                 f"resolved so far: {len(found)}")
                    if name:
                        found.append(name)

        if rejected:
            self.log(f"  [verify] {len(rejected)} local-resolver positives "
                     "refuted by DoH (resolver artifacts, not hosts)")
        new_hosts = 0
        for host in sorted(set(found)):
            before = len(self.ctx.state.subdomains())
            self.ctx.state.add_subdomain(host, "dns-fuzz")
            if len(self.ctx.state.subdomains()) > before:
                new_hosts += 1
                self.log(f"  [+] dns-fuzz: {host}")
        self.log(f"DNS fuzz: {new_hosts} new hosts "
                 f"({len(candidates)} env combos"
                 + (f" + {len(words)} wordlist names" if wl else "")
                 + ")")

    # -- live filtering ------------------------------------------------------

    def _takeover_check(self):
        """Subdomain takeover detection: resolve CNAMEs for every
        discovered subdomain; only when the CNAME matches a known
        take-over-able provider do we spend an HTTP request to check the
        signature error string. DNS-only otherwise (dig required)."""
        if not self.ctx.runner.has("dig"):
            self.log("takeover check skipped (dig not installed)")
            return
        subs = self.ctx.state.subdomains()
        candidates = 0
        for host in subs[:200]:
            result = self.ctx.runner.run(
                ["dig", "+short", "CNAME", host], timeout=30)
            if result.dry or not result.ok:
                continue
            for line in result.stdout.splitlines():
                cname = line.strip().rstrip(".")
                if not cname:
                    continue
                provider, signature = match_takeover_provider(cname)
                if not provider:
                    continue
                candidates += 1
                url = f"https://{host}/"
                try:
                    resp = self.ctx.client.get(url, label="takeover")
                except Exception:  # noqa: BLE001
                    continue
                if resp is None:
                    continue
                body = (resp.text or "").lower()
                if signature in body:
                    from core.state import Finding
                    self.ctx.state.add_finding(Finding(
                        vuln_type="subdomain_takeover", url=url,
                        param="CNAME", payload=cname,
                        evidence=f"CNAME -> {cname} ({provider}); "
                                 f"signature {signature!r} in response",
                        severity="high", confidence="high", status="new"))
                    self.log(f"  [+] takeover candidate: {host} -> {cname}")
        if candidates:
            self.log(f"takeover check: {candidates} provider-matched "
                     "CNAMEs examined")

    def _has_projectdiscovery_httpx(self) -> bool:
        """PATH check isn't enough: the Python `httpx` library ships a CLI
        with the same name. Verify it's the projectdiscovery Go tool."""
        if not self.ctx.runner.has("httpx"):
            return False
        probe = self.ctx.runner.run("httpx -version -silent", timeout=30)
        if probe.dry:
            return True     # dry-run mode: assume yes, nothing executes
        out = (probe.stdout or "") + (probe.stderr or "")
        return bool(re.search(r"httpx\s+v?\d", out, re.I)) or \
            "projectdiscovery" in out.lower()

    def _filter_live(self):
        subs = self.ctx.scope.filter_urls(
            "https://" + h for h in self.ctx.state.subdomains())
        hosts = [urlsplit(u).hostname for u in subs]

        if self._has_projectdiscovery_httpx():
            out = "live.txt"
            subs_file = "subs.txt"
            path = f"{self.ctx.loot_dir}/{subs_file}"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(hosts))
            self.ctx.runner.run(
                cmds.cmd_httpx_filter(subs_file, out), timeout=900,
                out_file=out)
            live = self._hosts_from_file(out)
        else:
            live = []
            for host in hosts[:MAX_FALLBACK_PROBE_HOSTS]:
                for scheme in ("https", "http"):
                    url = f"{scheme}://{host}/"
                    try:
                        resp = self.ctx.client.get(url, label="live-probe")
                    except Exception:  # noqa: BLE001
                        resp = None
                    if resp is not None and resp.status_code < 500:
                        live.append(host)
                        self.ctx.state.add_url(url, "recon-live",
                                                status=resp.status_code)
                        break
        for host in live:
            self.ctx.state.add_url(f"https://{host}/", "live-root")
        return live

    # -- URL harvesting ----------------------------------------------------

    def _harvest_urls(self, root, live):
        # built-in passive archive harvest (zero target traffic; this is
        # where the crawl-hidden parameterized URLs come from)
        if self.ctx.config.recon.use_passive_urls:
            self._harvest_passive_urls(root)
        if self.ctx.runner.has("waymore"):
            subs_file = "subs.txt"
            out = "waymore-urls.txt"
            path = f"{self.ctx.loot_dir}/{subs_file}"
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(self.ctx.state.subdomains()))
            self.ctx.runner.run(
                cmds.cmd_waymore(subs_file, out), timeout=1800,
                out_file=out)
            self._import_url_file(out, "waymore")
            return
        if self.ctx.runner.has("gau"):
            out = "gau-urls.txt"
            self.ctx.runner.run(cmds.cmd_gau(root, out), timeout=600,
                                out_file=out)
            self._import_url_file(out, "gau")
            return
        # built-in bounded crawl of seeds + live roots
        seeds = list(self.ctx.config.seed_urls) or \
            [f"https://{h}/" for h in live[:20]]
        self._crawl(seeds)

    def _harvest_cdx(self, root):
        """Wayback CDX: archived URL history for the root + wildcard.
        Passive third-party source (allowlisted in PASSIVE_PROVIDERS);
        the mechanical check is identical to the crt.sh pattern."""
        from urllib.parse import urlsplit
        dest = urlsplit(CDX_URL).hostname
        if dest not in PASSIVE_PROVIDERS:
            self.log(f"CDX host {dest!r} not in allowlist — refusing")
            return
        if self.ctx.config.dry_run:
            print(f"    [dry-run] GET {CDX_URL.format(q=root, limit=15000)[:80]}…")
            return
        collected = 0
        try:
            import requests as _r
            import time as _t
            # ONE domain-wide query (matchType=domain), patient timeout,
            # and 429-aware retry: CDX rate-limits aggressively and
            # answers with an HTML block page — back off 90s and retry
            # once before giving up on this source.
            resp = None
            for attempt in (1, 2):
                resp = _r.get(CDX_URL.format(q=root, limit=15000),
                              timeout=300,
                              headers={"User-Agent": "bounty-agents/1.0"})
                if resp.status_code != 429:
                    break
                self.log(f"CDX 429 rate-limited (attempt {attempt}) — "
                         "backing off 90s")
                _t.sleep(90)
            if resp.status_code == 200 and resp.text.strip() and \
                    resp.text.lstrip().startswith("["):
                rows = json.loads(resp.text)
                for row in rows[1:]:          # row[0] is the header
                    original = row[2]         # "original" column
                    if original and self.ctx.scope.check_url(original)[0]:
                        self.ctx.state.add_url(original, "wayback-cdx")
                        collected += 1
        except Exception as exc:  # noqa: BLE001
            self.log(f"CDX harvest failed: {exc}")
            return 0
        self.log(f"wayback CDX: {collected} in-scope archived URLs "
                 "imported (parameterized fuel for the hunters)")
        return collected

    def _harvest_otx(self, root):
        """OTX passive URL intel: historical URLs observed for the domain."""
        dest = urlsplit(OTX_URL).hostname
        if dest not in PASSIVE_PROVIDERS:
            return 0
        if self.ctx.config.dry_run:
            print(f"    [dry-run] GET {OTX_URL.format(d=root, p=1)}")
            return 0
        collected = 0
        try:
            import requests as _r
            for page in (1, 2):
                resp = _r.get(OTX_URL.format(d=root, p=page), timeout=60,
                              headers={"User-Agent": "bounty-agents/1.0"})
                if resp.status_code != 200:
                    break
                data = json.loads(resp.text)
                for row in data.get("results", []) or []:
                    url = row.get("url") or ""
                    if url and self.ctx.scope.check_url(url)[0]:
                        self.ctx.state.add_url(url, "otx")
                        collected += 1
                if not data.get("has_next"):
                    break
        except Exception as exc:  # noqa: BLE001
            self.log(f"OTX harvest failed: {exc}")
            return 0
        return collected

    def _harvest_urlscan(self, root):
        """urlscan.io public archive: page URLs recorded in public scans."""
        dest = urlsplit(URLSCAN_URL).hostname
        if dest not in PASSIVE_PROVIDERS:
            return 0
        if self.ctx.config.dry_run:
            print(f"    [dry-run] GET {URLSCAN_URL.format(d=root)}")
            return 0
        collected = 0
        try:
            import requests as _r
            resp = _r.get(URLSCAN_URL.format(d=root), timeout=60,
                          headers={"User-Agent": "bounty-agents/1.0"})
            if resp.status_code == 200:
                data = json.loads(resp.text)
                for row in data.get("results", []) or []:
                    page = row.get("page", {}) or {}
                    url = page.get("url") or ""
                    if url and self.ctx.scope.check_url(url)[0]:
                        self.ctx.state.add_url(url, "urlscan")
                        collected += 1
        except Exception as exc:  # noqa: BLE001
            self.log(f"urlscan harvest failed: {exc}")
            return 0
        return collected

    def _harvest_passive_urls(self, root):
        """All passive URL-intel sources (wayback CDX, OTX, urlscan.io) —
        zero target traffic; this is where crawl-hidden parameterized
        URLs come from. Unreachable sources fail fast and are skipped."""
        cdx = self._harvest_cdx(root)
        otx = self._harvest_otx(root)
        us = self._harvest_urlscan(root)
        total = cdx + otx + us
        self.log(f"passive URL intel: {total} in-scope archived URLs "
                 f"(cdx={cdx} otx={otx} urlscan={us})")
        return total

    def _import_url_file(self, out_file, source):
        try:
            with open(f"{self.ctx.loot_dir}/{out_file}", encoding="utf-8",
                      errors="replace") as fh:
                urls = [line.strip() for line in fh if line.strip()]
            kept = self.ctx.scope.filter_urls(urls)
            for url in kept[:20000]:
                self.ctx.state.add_url(url, source)
        except FileNotFoundError:
            pass

    def _crawl(self, seeds):
        """Bounded breadth-first crawl (depth and page caps per host)."""
        cfg = self.ctx.config.http
        queue = [(url, 0) for url in seeds]
        seen = set()
        pages_per_host = {}
        while queue:
            url, depth = queue.pop(0)
            if url in seen or depth > cfg.max_crawl_depth:
                continue
            seen.add(url)
            host = urlsplit(url).hostname or ""
            if pages_per_host.get(host, 0) >= cfg.max_pages_per_host:
                continue
            try:
                resp = self.ctx.client.get(url, label="crawl", patient=True)
            except Exception:  # noqa: BLE001
                continue
            if resp is None:
                continue
            pages_per_host[host] = pages_per_host.get(host, 0) + 1
            self.ctx.state.add_url(url, "crawl", status=resp.status_code)
            body = self.ctx.client.body_of(resp, 100000)
            for match in HREF_RE.findall(body):
                absolute = urljoin(url, match)
                if absolute.startswith(("mailto:", "tel:", "javascript:")):
                    continue
                if absolute not in seen:
                    queue.append((absolute, depth + 1))
