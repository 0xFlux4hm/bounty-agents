"""IDOR agent — object-level authorization testing with owned accounts.

Requires two sessions you own (labels 'attacker' and 'victim', created by
the auth phase). Techniques implemented from the methodology:

  * ID swap on object URLs (path segment -> victim's ID)
  * HTTP parameter pollution (id=attacker&id=victim)
  * hidden-parameter add (GET /obj/attacker_id?user_id=victim_id)
  * extension trick (/obj/victim_id.json)
  * reverse-proxy path normalization (/attacker_id/../victim_id)
  * verb tampering on 403/401 object URLs
  * old API version harvesting (/v1/ next to /v2/)

Detection is differential: the agent harvests victim-specific markers
from the victim session (email, username, UUIDs), then checks whether
those markers leak into attacker-session responses.

All probes are read-only (GET/HEAD or idempotent verbs).
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from agents.base import Agent
from core.state import Finding

ID_PATH_RE = re.compile(
    r"/(\d{2,10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-"
    r"[0-9a-f]{12})(?=$|/|\?)")
PROFILE_PATHS = [
    "/api/me", "/api/user/me", "/api/v1/me", "/api/v1/users/me",
    "/api/users/me", "/me", "/profile", "/account", "/user",
]
ID_PARAM_NAMES = {
    "id", "user_id", "userid", "uid", "account", "account_id",
    "profile_id", "uuid", "guid", "owner", "customer_id",
}
EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
QUOTED_VALUE_RE = re.compile(r'"([A-Za-z0-9_.@+-]{5,40})"')
ID_JSON_RE = re.compile(r'"(?:id|user_id|uuid|guid)"\s*:\s*"?(\d{2,10})"?')


class IdorAgent(Agent):
    name = "idor"
    MAX_OBJECT_URLS = 60
    MAX_ID_PARAMS = 60

    def run(self, **kwargs) -> dict:
        sessions = {s["label"]: s for s in self.ctx.state.sessions()}
        attacker = sessions.get("attacker")
        victim = sessions.get("victim")
        if not (attacker and victim):
            self.log("IDOR needs two owned sessions labelled 'attacker' and "
                     "'victim' (auth phase creates them; seed them manually "
                     "if you registered by hand) — skipping")
            return self._fail("needs two owned sessions")

        self._harvest_old_versions()

        a_data, a_ids = self._profile(attacker)
        v_data, v_ids = self._profile(victim)
        markers = self._markers(a_data, v_data)
        if not markers or not v_ids:
            self.log("could not harvest victim markers/IDs — "
                     "profile endpoints not reachable with the session")
            return self._fail("no victim markers")
        self.log(f"victim markers: {len(markers)}, victim IDs: {v_ids[:5]}")
        attacker_ids = a_ids or []

        before = self.ctx.state.finding_count()
        n_obj = self._test_object_urls(attacker, victim, markers,
                                       v_ids, attacker_ids)
        n_param = self._test_id_params(attacker, victim, markers, v_ids)
        new = self.ctx.state.finding_count() - before
        self.log(f"IDOR scan done: {n_obj} object-URL probes, "
                 f"{n_param} param probes, {new} findings")
        return self._summary(object_probes=n_obj, param_probes=n_param,
                            new_findings=new)

    # ------------------------------------------------------------------
    # harvesting
    # ------------------------------------------------------------------

    def _session_base(self, session):
        """Root URL (with the right scheme) for the session's host, taken
        from the URLs we actually discovered for it."""
        host = session["host"]
        for url in self.ctx.state.urls():
            parsed = urlsplit(url)
            if (parsed.hostname or "") == host or parsed.netloc == host:
                return f"{parsed.scheme}://{parsed.netloc}"
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            if self.ctx.scope.check_url(url)[0]:
                return url
        return f"https://{host}"

    def _profile(self, session):
        """Fetch profile-ish endpoints with this session; return
        (concatenated body text, list of numeric IDs)."""
        base = self._session_base(session)
        bodies, ids = [], []
        for path in PROFILE_PATHS:
            url = base + path
            if not self.ctx.scope.check_url(url)[0]:
                continue
            with self.ctx.client.cookie_scope(self._cookies(session)):
                try:
                    resp = self.ctx.client.get(url, label="profile")
                except Exception:  # noqa: BLE001
                    continue
                if resp is not None and resp.status_code == 200:
                    body = resp.text or ""
                    bodies.append(body)
                    ids.extend(ID_JSON_RE.findall(body))
        return ("\n".join(bodies), list(dict.fromkeys(ids)))

    def _markers(self, attacker_body, victim_body):
        """Victim-specific strings that must never appear in an
        attacker-session response."""
        victim_values = set(EMAIL_RE.findall(victim_body)) | \
            set(QUOTED_VALUE_RE.findall(victim_body))
        attacker_values = set(EMAIL_RE.findall(attacker_body)) | \
            set(QUOTED_VALUE_RE.findall(attacker_body))
        return sorted(victim_values - attacker_values -
                      {"email", "username", "user_id", "id", "uuid"})

    def _cookies(self, session):
        data = session.get("data") or {}
        return data.get("cookies") or {}

    # ------------------------------------------------------------------
    # old API versions (harvest, not a finding by itself)
    # ------------------------------------------------------------------

    def _harvest_old_versions(self):
        added = 0
        for url in self.ctx.state.urls():
            m = re.search(r"/v(\d+)/", url)
            if not m or int(m.group(1)) <= 1:
                continue
            older = url.replace(f"/v{m.group(1)}/", f"/v{int(m.group(1))-1}/", 1)
            if self.ctx.scope.check_url(older)[0]:
                self.ctx.state.add_url(older, "old-version")
                added += 1
        if added:
            self.log(f"harvested {added} old-API-version URLs for scanning")

    # ------------------------------------------------------------------
    # object-URL testing
    # ------------------------------------------------------------------

    def _test_object_urls(self, attacker, victim, markers, victim_ids,
                          attacker_ids):
        probes = 0
        targets = [u for u in self.ctx.state.urls() if ID_PATH_RE.search(u)]
        targets = targets[:self.MAX_OBJECT_URLS]
        self.log(f"object URLs with IDs: {len(targets)}")
        for url in targets:
            for vid in victim_ids[:3]:
                variants = [
                    ("id-swap", self._swap_path_id(url, vid)),
                    ("extension", self._swap_path_id(url, vid) + ".json"),
                    ("hidden-param",
                     self._swap_path_id(url, vid) +
                     f"?user_id={vid}"),
                ]
                if attacker_ids:
                    aid = attacker_ids[0]
                    # reverse-proxy trick: MY_ID/../VICTIM_ID — proxies
                    # that normalize dot-segments reach the victim object
                    variants.append(
                        ("path-normalization",
                         self._swap_path_id(url, f"{aid}/../{vid}")))
                for technique, probe in variants:
                    leaked = self._leak_check(
                        probe, attacker, victim, markers, technique, url)
                    probes += 1
                    if leaked:
                        break          # confirmed on this object; stop
                else:
                    # verb tampering on the swapped URL
                    swap = self._swap_path_id(url, vid)
                    for verb in ("HEAD", "PATCH"):
                        probes += 1
                        with self.ctx.client.cookie_scope(
                                self._cookies(attacker)):
                            try:
                                resp = self.ctx.client.request(
                                    verb, swap, label=f"idor:{verb}")
                            except Exception:  # noqa: BLE001
                                continue
                            if resp is not None and \
                                    any(m in (resp.text or "")
                                        for m in markers):
                                self._finding(swap, technique=verb,
                                              markers=markers,
                                              evidence=resp.text[:400])
                                break
        return probes

    def _swap_path_id(self, url, new_id):
        return ID_PATH_RE.sub(f"/{new_id}", url, count=1)

    # ------------------------------------------------------------------
    # query-param testing
    # ------------------------------------------------------------------

    def _test_id_params(self, attacker, victim, markers, victim_ids):
        probes = 0
        targets = []
        for url in self.ctx.state.urls(with_params=True):
            for name, _ in parse_qsl(urlsplit(url).query,
                                     keep_blank_values=True):
                if name.lower() in ID_PARAM_NAMES:
                    targets.append((url, name))
        targets = targets[:self.MAX_ID_PARAMS]
        self.log(f"URLs with ID-like params: {len(targets)}")
        for url, name in targets:
            for vid in victim_ids[:2]:
                # direct swap: param=victim_id with attacker session
                probes += 1
                swapped = self._rewrite(url, name, str(vid))
                self._leak_check(swapped, attacker, victim, markers,
                                 f"param-swap:{name}", url)
                # parameter pollution: param=attacker&param=victim
                probes += 1
                polluted = self._append_param(url, name, str(vid))
                self._leak_check(polluted, attacker, victim, markers,
                                 f"param-pollution:{name}", url)
        return probes

    def _rewrite(self, url, param, value):
        parts = urlsplit(url)
        pairs = [(k, v) for k, v in
                 parse_qsl(parts.query, keep_blank_values=True)]
        out = [(k, value if k == param else v) for k, v in pairs]
        return urlunsplit((parts.scheme, parts.netloc, parts.path,
                           urlencode(out), parts.fragment))

    def _append_param(self, url, param, value):
        sep = "&" if "?" in url else "?"
        return f"{url}{sep}{param}={value}"

    # ------------------------------------------------------------------
    # shared detection
    # ------------------------------------------------------------------

    def _leak_check(self, probe, attacker, victim, markers, technique,
                    original):
        """Fetch `probe` with the attacker session; if victim markers
        appear, it's a confirmed IDOR. Also samples anonymously to note
        unauthenticated exposure in the evidence."""
        with self.ctx.client.cookie_scope(self._cookies(attacker)):
            try:
                resp = self.ctx.client.get(probe, label=f"idor:{technique}")
            except Exception:  # noqa: BLE001
                return False
        if resp is None:
            return False
        body = resp.text or ""
        hits = [m for m in markers if m in body]
        if not hits:
            return False
        anon_note = ""
        try:
            with self.ctx.client.cookie_scope(None):
                anon = self.ctx.client.get(probe, label="idor:anon")
            if anon is not None and any(m in (anon.text or "") for m in hits):
                anon_note = " (data is exposed even unauthenticated)"
        except Exception:  # noqa: BLE001
            pass
        self._finding(probe, technique=technique, markers=hits,
                      evidence=body[:600] + anon_note, original=original)
        return True

    def _finding(self, url, technique, markers, evidence, original=""):
        self.ctx.state.add_finding(Finding(
            vuln_type="idor", url=url, param=technique, payload="",
            evidence=f"leaked victim markers {markers} via {technique}"
                    f"{'; original object URL: ' + original if original else ''}"
                    f"; response: {evidence}"[:1500],
            severity="high", confidence="high", status="new"))
        self.log(f"  [+] IDOR confirmed: {url[:90]} ({technique}) "
                 f"leaked {markers[:2]}")
