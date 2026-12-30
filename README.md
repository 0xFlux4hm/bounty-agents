# bounty-agents — autonomous bug bounty hunting pipeline

A multi-agent framework that turns a manual bug bounty methodology into an
autonomous pipeline: recon → discovery → auth → WAF adaptation → vulnerability
scanning → triage → report drafting, on one shared SQLite state store, with an
LLM brain (optional, any OpenAI-compatible endpoint) making the judgment calls.

Built for **authorized targets only**: assets that are in-scope of a bug bounty
program whose policy permits automated testing. Every request the framework
makes passes a hard scope gate and rate limiter before it leaves the machine.

```
                       ┌─────────────────────────────┐
                       │        run.py (CLI)          │
                       └──────────────┬──────────────┘
                                      │
                       ┌──────────────▼──────────────┐
                       │   Orchestrator (phase loop)  │
                       │   + Brain (LLM / rules)      │
                       └──────┬───────────────┬───────┘
              ┌──────────────┴───┐       ┌─────┴──────────────┐
              │  agents         │       │  core              │
              │  recon          │       │  scope (hard gate) │
              │  discovery      │◄──────┤  guardrails        │
              │  auth (browser) │       │  state (SQLite)    │
              │  waf (adaptive) │       │  brain (LLM/rules) │
              │  vuln (scanner) │       └─────┬──────────────┘
              │  idor (2-acct)  │              │
              │  triage         │             │
              │  report         │      ┌──────▼───────────────┐
              └────────┬────────┘      │ tools                │
                       │               │  SmartClient (WAF-   │
              ┌────────▼─────────┐     │  adaptive HTTP)     │
              │ integrations    │     │  ToolRunner (ffuf,   │
              │  captcha (2cap) │     │  dalfox, arjun...)   │
              │  mailbox (IMAP) │     │  commands (the        │
              │  oob (interactsh)│    │  methodology)        │
              └─────────────────┘     └──────────────────────┘
```

---

## Quickstart

```bash
pip install -r requirements.txt          # pyyaml + requests

# 1) rehearse — logs every request/command, sends NO traffic:
python3 run.py --config config.example.yaml --dry-run --offline

# 2) verify the detection engine against the local mock target
#    (four seeded vulns, loopback only, zero external traffic):
python3 tests/selftest.py

# 3) go live on your authorized program:
cp config.example.yaml config.yaml        # fill target/scope/auth/llm
python3 run.py --config config.yaml
```

Phases can be run individually:

```bash
python3 run.py --config config.yaml --phases recon,discovery
python3 run.py --config config.yaml --phases auth,vuln,triage,report
```

State persists in `workspace/<target>/state.db` between runs, so you can
recon today, scan tomorrow, and the pipeline picks up where it left off.

---

## The autonomy stack

| Capability | Status | Where |
|---|---|---|
| Recon chain (subs → live → URLs → takeover check) | works, tools optional | `agents/recon_agent.py` |
| Hidden params / paths / JS secrets | works, tools optional | `agents/discovery_agent.py` |
| **Deep JS analysis** (doctrine bb-js): sourcemap recovery, endpoints/GraphQL/WebSocket extraction, secret signatures, DOM-XSS source/sink taint pairing, auth-logic markers, internal/staging hosts, feature flags, optional LLM semantic pass | works in pure Python | `agents/js_agent.py`, `skills/bb-js.md` |
| Open redirect / CORS / 403 bypass / XSS reflection / SSRF-OOB / host header / cache deception | works in pure Python | `agents/vuln_agent.py` |
| SQLi (error + bounded time-based, GET params + login panel) | works in pure Python | `agents/vuln_agent.py`, `agents/flows_agent.py` |
| LFI / directory traversal (dot-segments, encoded, null-byte) | works in pure Python | `agents/vuln_agent.py` |
| Cookie flag audit / email enumeration | works in pure Python | `agents/vuln_agent.py` |
| Rate-limit probe (own account) | policy-gated, default off | `agents/vuln_agent.py` |
| IDOR (ID swap, param pollution, `../` trick, extension, verb tampering, old API versions) | needs two owned sessions | `agents/idor_agent.py` |
| Reset-password email pollution (duplicates, CRLF cc/bcc, JSON arrays) | works in pure Python | `agents/flows_agent.py` |
| Race condition (bounded 8-request burst on own endpoint) | config-driven | `agents/flows_agent.py` |
| Registration email variations (%00/dots/+1/case) | gated, default off | `agents/flows_agent.py` |
| Subdomain takeover | CNAME + signature match, needs `dig` | `agents/recon_agent.py` |
| Deep XSS (dalfox, waf-evasion, blind) | auto when dalfox installed | `tools/commands.py` |
| Two-account registration (attacker/victim via +aliasing) | needs Playwright | `agents/auth_agent.py` |
| CAPTCHA solving | 2captcha / manual adapters, policy-gated | `integrations/captcha.py` |
| Email confirmation / OTP retrieval | IMAP or manual | `integrations/mailbox.py` |
| WAF adaptation | block detect, backoff, UA/proxy rotation, pacing auto-slowdown | `tools/http.py`, `agents/waf_agent.py` |
| crawley / passurls / subjack / IIS shortname (Burp-proxy workflows) | command templates ready | `tools/commands.py` |
| Finding triage + severity | LLM or rules | `agents/triage_agent.py`, `core/brain.py` |
| Report drafting | markdown per finding + index | `agents/report_agent.py` |
| Report **submission** | **manual by design** | you |

### Not automated (deliberately, or by nature)

These methodology sections are NOT covered by autonomous probes — they
need interactive browser work, business-logic judgment, or carry too much
collision risk to run unattended:

* **File-upload battery** — upload bypasses (null byte, magic bytes,
  polyglots), pixel floods (DoS-gated), zip slip.
* **CSRF PoC generation, OAuth deep chains, response manipulation,
  2FA interactive flows, XPath/NoSQL login bypasses** — interactive
  Burp/analysis work.
* **Origin-IP hunting, blind XSS via proxy Match&Replace** —
  external-service workflows (Shodan/Censys/Burp) needing API keys or
  a running Burp.
* **Default-credential brute force on admin panels** — gated
  (`allow_bruteforce_others`) because it hammers other people's
  infrastructure.

### The mechanical scope gate (principle: gate is law)

Two enforcement points, both mechanical rather than behavioral — an
agent cannot "decide" to route around them:

1. **HTTP layer** (`tools/http.py`): `SmartClient.request` calls
   `ScopeGuard.assert_url` first; out-of-scope URLs raise
   `ScopeViolation` and the request never leaves the machine.
   Userinfo-in-authority (`https://evil@target`) is rejected as a
   classic scope-bypass trick.
2. **Subprocess layer** (`tools/runner.py`): before any external tool
   executes, its command is host-extracted (URLs, `host:` headers,
   `-d/--domain/--target` flags, `gau`'s positional domain) and every
   host is asserted against the scope guard. An out-of-scope host
   returns a blocked result (rc 403) — the command never runs.

Passive data providers (`crt.sh`) sit in one fixed allowlist
(`core/scope.py: PASSIVE_PROVIDERS`) consulted by both layers. Every
allow/deny decision is appended to `workspace/<target>/gate-trace.log`
— an audit trail of exactly what the gate let through. Documented
limitation: hosts in positions other than URLs / host headers /
domain flags aren't extracted; tool targets arriving via input files
(ffuf wordlists, waymore URL lists) are scope-filtered at write time.

Candidates are not findings: hunters record evidence-backed findings
with status `new`; triage must REPLAY the probe (re-verification) and,
for open redirects, run a negative control (payload swapped for an
inert value — the marker must vanish, or the finding is falsified).
Only findings that survive become `validated`; unverifiable ones sit
in `needs-review` or are demoted to `likely-false-positive`. Handoffs
between agents carry locations + observations in the state DB, never
another agent's verdict.

### What "full autonomy" deliberately excludes

The framework blocks these by default because nearly all programs prohibit
them; each is gated behind a policy flag AND your confirmation that the
program allows it:

Nothing is double-keyed or re-confirmed at runtime: the config file is
the operator's authorization record, one flag per class. These stay
flag-gated (off by default) because every major platform's policy
prohibits them — enabling one is the operator's call for their program:

* **DoS-class tests** — pixel flood, large-file upload, zip bombs
* **Email bombing** — reset-link / OTP SMS spam
* **Brute-forcing accounts you don't own** (rate-limit *detection* on
  your own account is fine and implemented)
* **Destructive actions** — file overwrite, path-traversal writes

Check `policy:` in the config; every denied action is logged in the run
report so you can see exactly what the agent chose *not* to do — flip a
flag and it runs on the next execution with no other ceremony.

---

## Configuration highlights (`config.yaml`)

* `target.root_domain` + `scope.in_scope` — the hard gate's allowlist.
  Every URL must resolve to these hosts or the request never happens.
* `llm:` — any OpenAI-compatible endpoint (OpenAI, z.ai GLM, local Ollama).
  Omit it and everything still runs on the rule-based brain.
* `auth:` + `mailbox:` — the account automation. Use an address you own;
  a catch-all domain + IMAP is the fully autonomous path, `manual` is the
  zero-config path (the agent pauses and you paste the confirmation link).
* `oob:` — point at your interactsh server / Burp Collaborator / a
  wildcard-DNS VPS. Every blind SSRF probe gets a unique label so one
  callback in your logs maps to one exact parameter.
* `proxies:` — list of proxies for rotation after each block.
* `policy:` — rate limits + technique gates (see above).

## External tools (all optional — built-in fallbacks cover the gap)

| Tool | Used for |
|---|---|
| subfinder / sublist3r | subdomain enumeration (crt.sh fallback built-in) |
| httpx (projectdiscovery) | live filtering (bounded Python probing fallback) |
| waymore / gau | archived URLs (bounded crawler fallback) |
| arjun | hidden parameters (differential probe fallback) |
| ffuf / dirsearch | content + subdomain fuzzing (common-path probe fallback) |
| dalfox | deep XSS with WAF evasion + blind callback |
| katana / gospider | crawling (built-in crawler fallback) |
| wafw00f | WAF fingerprinting |
| kiterunner | full-endpoint fuzzing |
| playwright (pip) | browser-driven account automation |

Note: the Python `httpx` library ships a CLI with the same name as the Go
tool — the recon agent fingerprints it (`httpx -version`) before trusting it.

---

## File map

```
run.py                     CLI (phases, dry-run, offline, target override)
core/config.py             YAML → typed config
core/scope.py              hard scope gate (every request)
core/guardrails.py         rate limiter + technique policy gates
core/state.py              SQLite: assets/urls/params/findings/sessions
core/brain.py              LLM brain + rule fallback (classification, next-phase)
core/orchestrator.py       phase loop, fault isolation, adaptive extra pass
tools/http.py              SmartClient: WAF detection, backoff, UA/proxy
                           rotation, cookie_scope for session-differential probes
tools/runner.py            safe subprocess runner (timeouts, dry-run)
tools/commands.py          the methodology's exact commands, parameterized
agents/recon_agent.py      subs → live → URLs → takeover check (crt.sh passive)
agents/discovery_agent.py  params, paths, JS endpoint + secret mining
agents/js_agent.py        deep JS analysis: sourcemap recovery, secret
                          signatures, DOM-XSS taint pairs, auth markers
                          (doctrine in skills/bb-js.md)
agents/auth_agent.py       Playwright 2-account registration + captcha + mailbox
agents/waf_agent.py        fingerprinting + adaptive pacing strategy
agents/vuln_agent.py       the scanner (11 vuln tests in pure Python)
agents/idor_agent.py       object-authz tests with owned attacker/victim sessions
agents/triage_agent.py     dedupe + re-verify + classify
agents/report_agent.py     markdown reports + index + guardrail statement
integrations/captcha.py    2captcha / manual / disabled
integrations/mailbox.py    IMAP / manual confirmation retrieval
integrations/oob.py        labelled OOB endpoints for blind testing
tests/selftest.py          live mock-target detection test (loopback only)
skills/*.md                doctrine layer: bb-scope first + per-phase
                          skills (connect/map/find/prove/chain/fix/
                          report/learn/js) — methodology lives outside
                          agent prompts and can evolve
```

## Adding a new vulnerability class

1. Add a `test_<class>()` method to `agents/vuln_agent.py` using
   `self.ctx.client` for requests (this inherits scope/rate/WAF handling).
2. Add severity rules to `SEVERITY_RULES` in `core/brain.py` and impact /
   remediation prose to `agents/report_agent.py`.
3. Optionally add a replay check to `TriageAgent._reverify`.

## Legal & operational notes

* Authorized bug bounty scope only — the config's `scope.in_scope` is
  the authorization record (logged to AUTHORIZATION.md); requests and
  commands outside it are mechanically refused.
* Read the program's automation policy: some prohibit automated testing
  entirely, some prohibit CAPTCHA circumvention, most prohibit DoS.
* Report submission stays manual: the agent drafts, you review and submit.
  Autonomous submission is where hallucinated findings become other
  people's triage burden.
* Rate limits default conservative (60 req/host/min). Tune down for
  fragile targets, up only when you know the infra can take it.

## Verified by

`tests/selftest.py` — spins up a local mock target on 127.0.0.1 seeded
with thirteen vulnerabilities (open redirect, CORS reflection with
credentials, 403 bypass via extension trick, XSS reflection, IDOR on an
object endpoint, SQLi error-based + login-panel SQLi, LFI path
traversal, reset-email parameter pollution, race condition on an
unlocked counter, insecure session cookie, plus a JS bundle with a
DOM-XSS source/sink pair, wildcard postMessage, and AWS/mapbox keys
recovered through a source map) plus a seeded attacker/victim session
pair, and asserts the full 8-state pipeline detects all thirteen,
produces all artifacts (candidates.md, pocs/ with a replay-verified
PoC, chains.md, remediation, learnings, phase summaries,
AUTHORIZATION.md, js-analysis.md) and enforces the scope gate (3
verdicts). All checks pass.

Untested here (no sandbox capability for them, code paths reviewed only):
Playwright registration, 2captcha/IMAP/OOB integrations, dig-based
takeover, and every external-tool handoff (dalfox/arjun/ffuf/waymore).
Expect to tune selectors/config on first contact with a real target.
