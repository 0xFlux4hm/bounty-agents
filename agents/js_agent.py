"""JS agent — deep client-side JavaScript analysis (doctrine: bb-js).

Implements the operator's JS-analysis doctrine in the map phase:

  1. Ingest & Normalize: fetch JS (scope-gated), detect framework and
     bundler markers, recover source maps (sourcesContent preferred —
     original source over minified, per doctrine).
  2. Static Extraction: endpoints (REST paths, GraphQL ops, WebSocket
     URLs), secrets (high-confidence signatures + severity ladder),
     sensitive sinks, taint sources, routes, feature flags, internal
     and staging hosts.
  3. Semantic layer: file-level source/sink taint pairing (honest
     heuristic, no full dataflow), auth-logic markers, plus an LLM
     pass over recovered sources when a brain is configured.
  4. Prioritized report (js-analysis.md) with the doctrine's exact
     output sections; candidates registered into the shared state.

Static extraction is mechanical and deterministic. The semantic layer
is explicitly best-effort — DOM-XSS candidates register as
needs-review at the prover (client-side sinks cannot be replayed
mechanically); secrets are evidence-provable and validate directly.
"""
from __future__ import annotations

import json as _json
import os
import re
import time
from urllib.parse import urljoin, urlsplit

from agents.base import Agent
from core.state import Finding

# ---------------------------------------------------------------- regexes

FRAMEWORK_MARKERS = {
    "React": ("__REACT_DEVTOOLS_GLOBAL_HOOK__", "react-dom"),
    "Next.js": ("__NEXT_DATA__", "/_next/"),
    "Vue": ("__VUE__", "vue.runtime"),
    "Nuxt": ("__NUXT__", "/_nuxt/"),
    "Angular": ("ng-version", "angular"),
    "Svelte": ("__svelte", "svelte-"),
}
BUNDLER_MARKERS = {
    "Webpack": "webpackJsonp", "Vite": "__vite", "Rollup": "rollup",
    "esbuild": "__esbuild",
}

ABS_URL_RE = re.compile(r'https?://[A-Za-z0-9._%:/?=&-]{4,}')
WS_URL_RE = re.compile(r'\bwss?://[^\s"\'<>]{4,}')
REST_PATH_RE = re.compile(
    r'["\'](/(?:api|v[0-9]|admin|graphql|internal|debug|auth|user|'
    r'account|settings|export|report)[A-Za-z0-9_/\-\.]{0,120})["\']')
GRAPHQL_OP_RE = re.compile(
    r'\b(query|mutation|subscription)\s+(\w+)[^{;]{0,60}\{')
SOURCEMAP_RE = re.compile(r'//[#@]\s*sourceMappingURL=([^\s]+)')

SECRET_SIGNATURES = [
    ("aws-access-key", re.compile(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b'),
     "critical"),
    ("stripe-live-key", re.compile(r'\b[sr]k_live_[0-9a-zA-Z]{20,}\b'),
     "critical"),
    ("github-token", re.compile(r'\bgh[pousr]_[A-Za-z0-9]{36,}\b'),
     "critical"),
    ("private-key-block", re.compile(
        r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'), "critical"),
    ("google-api-key", re.compile(r'\bAIza[0-9A-Za-z\-_]{35}\b'), "high"),
    ("slack-token", re.compile(r'\bxox[baprs]-[0-9A-Za-z-]{10,}\b'),
     "high"),
    ("jwt", re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
                       r'\.[A-Za-z0-9_-]{5,}\b'), "medium"),
    ("mapbox-token", re.compile(r'\bpk\.eyJ[0-9A-Za-z._-]{20,}\b'),
     "medium"),
    ("generic-secret-assignment", re.compile(
        r'\b(?:apiKey|api_key|secret|password)["\']?\s*[:=]\s*["\']'
        r'[A-Za-z0-9+/_-]{16,}["\']', re.I), "medium"),
    ("sentry-dsn", re.compile(r'https://[0-9a-f]{16,}@sentry\.io/'),
     "low"),
]

SINK_PATTERNS = [
    ("innerHTML/outerHTML assignment", re.compile(
        r'\.(?:innerHTML|outerHTML)\s*=')),
    ("document.write", re.compile(r'document\.write(?:Ln)?\s*\(')),
    ("eval()", re.compile(r'\beval\s*\(')),
    ("new Function()", re.compile(r'new\s+Function\s*\(')),
    ("string setTimeout/setInterval", re.compile(
        r'set(?:Timeout|Interval)\(\s*["\']')),
    ("insertAdjacentHTML", re.compile(r'insertAdjacentHTML\s*\(')),
    ("dangerouslySetInnerHTML", re.compile(r'dangerouslySetInnerHTML')),
    ("v-html", re.compile(r'\bv-html')),
]

SOURCE_PATTERNS = [
    ("location", re.compile(
        r'location\.(?:href|hash|search|pathname)|document\.location')),
    ("URLSearchParams", re.compile(r'\bURLSearchParams\b')),
    ("postMessage listener", re.compile(
        r'addEventListener\(\s*["\']message["\']')),
    ("storage read", re.compile(r'(?:local|session)Storage\.getItem')),
]

AUTH_MARKERS = [
    ("Authorization: Bearer construction", re.compile(
        r'["\']Authorization["\']\s*[,:]\s*["\']?Bearer\b')),
    ("client-side role check", re.compile(
        r'\b(?:role|isAdmin|is_admin)\s*[:=]\s*["\'](?:admin|superadmin|'
        r'root)["\']')),
    ("token persisted to storage", re.compile(
        r'(?:local|session)Storage\.setItem\(\s*["\']'
        r'(?:token|jwt|access_token|auth)')),
]

POLLUTION_MARKERS = [
    ("explicit __proto__ reference", re.compile(r'["\']__proto__["\']')),
    ("recursive merge pattern", re.compile(
        r'\b(?:merge|deepMerge|deepExtend|deepAssign)\s*\(')),
]

INTERNAL_HOST_RE = re.compile(
    r'\b[a-zA-Z0-9-]*(?:internal|staging|stag|preprod|sandbox|corp|'
    r'intranet)[a-zA-Z0-9.-]*\.[a-z]{2,}\b')
DEBUG_FLAG_RE = re.compile(
    r'\b(?:isDebug|debugMode|DEBUG_MODE|__DEV__|enableDebug|featureFlags?)'
    r'\b\s*[:=]')
ROUTE_RE = re.compile(
    r'(?:path:\s*["\'](/[^"\']+)["\']|pushState\([^,]+,[^,]*,\s*'
    r'["\']([^"\']+)["\'])')
POSTMSG_STAR_RE = re.compile(r'\.postMessage\(\s*[^)]*["\']\*["\']')
POSTMSG_LISTENER_RE = re.compile(
    r'addEventListener\(\s*["\']message["\']')
ORIGIN_CHECK_RE = re.compile(r'\be\.origin\s*(?:===|!==|==)\s')


def _line_no(text: str, pos: int) -> int:
    return text[:pos].count("\n") + 1


def _snippet(text: str, pos: int, width: int = 100) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    return text[start: end if end != -1 else len(text)].strip()[:width]


class JsAgent(Agent):
    name = "js"
    MAX_JS_FILES = 150
    MAX_CONTENT_CHARS = 400_000
    MAX_LLM_CHARS = 120_000

    def run(self, **kwargs) -> dict:
        js_urls = [u for u in self.ctx.state.urls()
                   if u.split("?")[0].endswith(".js")][:self.MAX_JS_FILES]
        self.log(f"ingesting {len(js_urls)} JS files "
                 "(framework detect, sourcemap recovery, static+semantic)")

        self._taint_pairs = []       # (url, sink_ev, source_ev)
        self._postmsg_issues = []   # (url, evidence)
        self._sources_blob = ""     # recovered sources for the LLM pass

        frameworks, bundlers = set(), set()
        endpoints, ws_urls, graphql_ops = set(), set(), set()
        secrets = []                # (name, severity, url, snippet, line)
        sink_notes, source_notes = [], []
        auth_notes, pollution = [], []
        hosts, flags, routes = set(), set(), set()
        files_ingested = maps_recovered = 0

        for url in js_urls:
            resp = self._fetch(url)
            if resp is None:
                continue
            body = resp.text or ""
            files_ingested += 1
            for fw, markers in FRAMEWORK_MARKERS.items():
                if any(m in body for m in markers):
                    frameworks.add(fw)
            for bl, marker in BUNDLER_MARKERS.items():
                if marker in body:
                    bundlers.add(bl)

            # sourcemap recovery — original source preferred per doctrine,
            # but sourcesContent can be PARTIAL (cover only some files), so
            # we analyze the recovered originals AND the minified bundle
            m = SOURCEMAP_RE.search(body)
            recovered = None
            if m:
                map_url = urljoin(url, m.group(1))
                recovered = self._recover_sourcemap(map_url, url)
                if recovered:
                    maps_recovered += 1

            self._sources_blob = (
                self._sources_blob + "\n" + body + "\n" +
                (recovered or ""))[: self.MAX_LLM_CHARS]

            for content in (body, recovered):
                if not content:
                    continue
                self._extract_static(url, content, endpoints, ws_urls,
                                     graphql_ops, secrets, sink_notes,
                                     source_notes, auth_notes, pollution,
                                     hosts, flags, routes)

        # semantic layer: file-level source/sink pairing (best-effort)
        candidates = [
            ("dom_xss", url, f"sink: {s} | source: {o}", "high", "medium")
            for url, s, o in self._taint_pairs]
        candidates += [
            ("postMessage_insecure", url, ev, "medium", "medium")
            for url, ev in self._postmsg_issues]
        brain_findings = self._llm_semantic_pass()

        # register candidates into the shared state (evidence-backed)
        for vuln_type, url, evidence, severity, confidence in candidates:
            self.ctx.state.add_finding(Finding(
                vuln_type=vuln_type, url=url, param="js-analysis",
                payload="", evidence=evidence, severity=severity,
                confidence=confidence, status="new"))
        for name, severity, url, snippet, line in secrets:
            self.ctx.state.add_finding(Finding(
                vuln_type="info_disclosure", url=url, param="js-source",
                payload="", evidence=f"{name} (line {line}): "
                                     f"{snippet[:100]}",
                severity=severity, confidence="high", status="new"))

        # map contribution: in-scope endpoints enter the URL set
        roots = {f"{urlsplit(u).scheme}://{urlsplit(u).netloc}"
                 for u in js_urls}
        added = 0
        for ep in sorted(endpoints):
            full = ep if ep.startswith("http") else \
                next((urljoin(root, ep) for root in roots
                      if self.ctx.scope.check_url(urljoin(root, ep))[0]),
                     None)
            if full and self.ctx.scope.check_url(full)[0]:
                before = len(self.ctx.state.urls())
                self.ctx.state.add_url(full, "js-analysis")
                added += len(self.ctx.state.urls()) - before

        self._write_report(js_urls, files_ingested, maps_recovered,
                           frameworks, bundlers, endpoints, ws_urls,
                           graphql_ops, secrets, sink_notes, source_notes,
                           auth_notes, pollution, hosts, flags, routes,
                           candidates, brain_findings, added)
        return self._summary(files=files_ingested, sourcemaps=maps_recovered,
                             endpoints=len(endpoints), secrets=len(secrets),
                             candidates=len(candidates) +
                             len(brain_findings),
                             urls_added=added)

    # -- ingest helpers ------------------------------------------------------

    def _fetch(self, url):
        try:
            return self.ctx.client.get(url, label="js-fetch")
        except Exception:  # noqa: BLE001
            return None

    def _recover_sourcemap(self, map_url, js_url):
        """Fetch the .map; prefer sourcesContent (original source)."""
        if not self.ctx.scope.check_url(map_url)[0]:
            return None
        resp = self._fetch(map_url)
        if resp is None or resp.status_code != 200:
            return None
        try:
            data = _json.loads(resp.text)
            contents = data.get("sourcesContent") or []
            sources = data.get("sources") or []
            original = "\n".join(
                f"/* ==== {src} ==== */\n{content}"
                for src, content in zip(sources, contents) if content)
            if original.strip():
                self.log(f"  [sourcemap] recovered original source for "
                         f"{js_url.rsplit('/', 1)[-1]}")
                return original[: self.MAX_CONTENT_CHARS]
        except (ValueError, TypeError):
            pass
        return None

    # -- static extraction ------------------------------------------------------

    def _extract_static(self, url, body, endpoints, ws_urls, graphql_ops,
                        secrets, sink_notes, source_notes, auth_notes,
                        pollution, hosts, flags, routes):
        for m in ABS_URL_RE.finditer(body):
            endpoints.add(m.group(0))
        for m in REST_PATH_RE.finditer(body):
            endpoints.add(m.group(1))
        for m in WS_URL_RE.finditer(body):
            ws_urls.add(m.group(0))
        for m in GRAPHQL_OP_RE.finditer(body):
            graphql_ops.add(f"{m.group(1)} {m.group(2)}")
        for m in ROUTE_RE.finditer(body):
            routes.add(m.group(1) or m.group(2))

        for name, pattern, severity in SECRET_SIGNATURES:
            for m in pattern.finditer(body):
                secrets.append((name, severity, url,
                                m.group(0), _line_no(body, m.start())))

        file_sinks = [(label, _snippet(body, m.start()),
                       _line_no(body, m.start()))
                      for label, pat in SINK_PATTERNS
                      for m in pat.finditer(body)]
        file_sources = [(label, _snippet(body, m.start()),
                         _line_no(body, m.start()))
                        for label, pat in SOURCE_PATTERNS
                        for m in pat.finditer(body)]

        for label, snip, line in file_sinks:
            sink_notes.append((url, f"L{line} {label}: {snip[:90]}"))
            if file_sources:
                src_label, src_snip, src_line = file_sources[0]
                self._taint_pairs.append((
                    url,
                    f"L{line} {label}: {snip[:80]}",
                    f"L{src_line} {src_label}: {src_snip[:80]}"))
        for label, snip, line in file_sources:
            source_notes.append((url, f"L{line} {label}: {snip[:90]}"))

        for label, pattern in AUTH_MARKERS:
            for m in pattern.finditer(body):
                auth_notes.append((url, f"{label} (L{_line_no(body, m.start())}"
                                       f"): {_snippet(body, m.start())[:80]}"))

        # postMessage issues: wildcard targetOrigin, or listener without
        # an origin check in the same file
        for m in POSTMSG_STAR_RE.finditer(body):
            self._postmsg_issues.append((
                url, f"L{_line_no(body, m.start())} postMessage with "
                      f"wildcard targetOrigin '*': "
                      f"{_snippet(body, m.start())[:80]}"))
        if POSTMSG_LISTENER_RE.search(body) and \
                not ORIGIN_CHECK_RE.search(body):
            self._postmsg_issues.append((
                url, "message event listener present with no e.origin "
                     "validation in the same file"))

        for label, pattern in POLLUTION_MARKERS:
            for m in pattern.finditer(body):
                pollution.append((url, f"{label} "
                                 f"(L{_line_no(body, m.start())}): "
                                 f"{_snippet(body, m.start())[:80]}"))

        for m in INTERNAL_HOST_RE.finditer(body):
            hosts.add(m.group(0))
        for m in DEBUG_FLAG_RE.finditer(body):
            flags.add(_snippet(body, m.start())[:80])

    # -- semantic LLM pass (only when a brain is configured) ----------------

    def _llm_semantic_pass(self):
        """Doctrine layer 3 'Semantic & Contextual': rules cover taint
        pairing; the LLM pass handles purpose/logic when configured.
        Returns [] without a brain — never fabricated."""
        if not self.ctx.brain.available() or not self._sources_blob.strip():
            return []
        blob = self._sources_blob[:12000]
        system = (
            "You are a JavaScript security analyst. Analyze the "
            "client-side source and return ONLY JSON: a list of "
            "{title, severity (critical/high/medium/low), evidence "
            "(code line), why, next steps}. Report only issues actually "
            "present. Focus on auth logic, role checks, hidden admin "
            "flows.")
        result = self.ctx.brain.ask_json(system, blob)
        if isinstance(result, list):
            return [item for item in result[:10]
                    if isinstance(item, dict) and item.get("title")]
        return []

    # -- report ----------------------------------------------------------------

    def _write_report(self, js_urls, files, maps, frameworks, bundlers,
                      endpoints, ws_urls, graphql_ops, secrets, sink_notes,
                      source_notes, auth_notes, pollution, hosts, flags,
                      routes, candidates, brain_findings, added):
        path = os.path.join(self.ctx.workspace, "js-analysis.md")
        lines = [
            "# JS deep analysis",
            f"_generated {time.strftime('%Y-%m-%d %H:%M:%S')}_", "",
            "## Ingested", "",
            f"- files: {files} JS URLs from the map phase",
            f"- source maps recovered (original source used): {maps}",
            f"- frameworks detected: "
            f"{', '.join(sorted(frameworks)) or '(none)'}",
            f"- bundlers detected: {', '.join(sorted(bundlers)) or '(none)'}",
            "",
            "## Summary", "",
            f"- endpoints extracted: {len(endpoints)} "
            f"(+{added} in-scope added to the map's URL set)",
            f"- secrets: {len(secrets)}; DOM-XSS taint candidates: "
            f"{sum(1 for c in candidates if c[0] == 'dom_xss')}; "
            f"auth markers: {len(auth_notes)}",
            f"- internal/staging hosts: {len(hosts)}; feature flags: "
            f"{len(flags)}",
            "",
            "## Extracted Endpoints & Routes", "",
        ]
        lines += [f"- `{e}`" for e in sorted(endpoints)[:200]] or \
            ["- (none)"]
        if ws_urls:
            lines += ["", "### WebSockets", ""] + \
                [f"- `{w}`" for w in sorted(ws_urls)]
        if graphql_ops:
            lines += ["", "### GraphQL operations", ""] + \
                [f"- `{g}`" for g in sorted(graphql_ops)]
        if routes:
            lines += ["", "### Client-side routes", ""] + \
                [f"- `{r}`" for r in sorted(set(routes))]
        lines += ["", "## Secrets & Sensitive Data", ""]
        lines += [f"- **[{sev}]** {name} — `{snip[:80]}` "
                  f"(L{line}, `{url.rsplit('/', 1)[-1]}`)"
                  for name, sev, url, snip, line in secrets] or \
            ["- (none)"]
        lines += ["", "## Authentication & Authorization Logic", ""]
        lines += [f"- {note} (`{u.rsplit('/', 1)[-1]}`)"
                  for u, note in auth_notes] or ["- (no markers found)"]
        if source_notes:
            lines += ["", "### Taint sources observed", ""] + \
                [f"- {n} (`{u.rsplit('/', 1)[-1]}`)"
                 for u, n in source_notes[:40]]
        if sink_notes:
            lines += ["", "### Sinks observed", ""] + \
                [f"- {n} (`{u.rsplit('/', 1)[-1]}`)"
                 for u, n in sink_notes[:40]]
        lines += ["", "## Client-Side Vulnerabilities", ""]
        lines += [f"- **[{sev}] {vtype}** — {ev[:140]} (`{url}`)"
                  for vtype, url, ev, sev, _conf in candidates] or \
            ["- (no source/sink pairs found)"]
        if pollution:
            lines += ["", "### Prototype pollution candidates", ""] + \
                [f"- {p} (`{u.rsplit('/', 1)[-1]}`)"
                 for u, p in pollution]
        lines += ["", "## Interesting Findings & Hidden Functionality", ""]
        lines += [f"- internal/staging host: `{h}`"
                  for h in sorted(hosts)]
        lines += [f"- flag: `{f}`" for f in sorted(flags)] or \
            ["- (none)"]
        if brain_findings:
            lines += ["", "### Brain (semantic) findings", ""] + \
                [f"- **[{f.get('severity', 'info')}]** "
                 f"{f.get('title')}: {f.get('why', '')[:120]}"
                 for f in brain_findings]
        lines += ["", "## Recommended Next Steps", ""]
        lines += self._next_steps(secrets, candidates, endpoints, hosts)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        self.log(f"js analysis report: {path} "
                 f"(secrets={len(secrets)}, candidates={len(candidates)})")

    def _next_steps(self, secrets, candidates, endpoints, hosts):
        steps = []
        if any(sev in ("critical", "high")
               for _n, sev, _u, _s, _l in secrets):
            steps.append("- Validate the exposed key(s) against their "
                         "provider (out-of-band, non-destructive) and "
                         "report with evidence of authentication.")
        if any(v == "dom_xss" for v, *_ in candidates):
            steps.append("- Craft `#<img src=x onerror=alert(1)>` on the "
                         "affected route and verify execution manually "
                         "(Burp browser) — sink confirmed, flow needs "
                         "manual proof.")
        admin_eps = [e for e in endpoints if "admin" in e]
        if admin_eps:
            steps.append("- Test the admin endpoints with the attacker "
                         "session for missing authorization (hand off to "
                         "the IDOR phase).")
        if hosts:
            steps.append("- Resolve the internal/staging hosts and check "
                         "whether they are reachable/in scope before any "
                         "further probing.")
        return steps or [
            "- Nothing high-priority surfaced; feed the extracted "
            "endpoints into the find phase."]
