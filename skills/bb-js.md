# bb-js — doctrine: deep client-side JavaScript analysis

**Mission:** deeply analyze client-side JavaScript (and related source
maps) to discover high-impact vulnerabilities, hidden attack surface,
secrets, and logic flaws.

## Core objectives (priority order)

1. Extract every possible API endpoint, GraphQL operation, WebSocket
   URL, and internal path.
2. Identify secrets, API keys, tokens, hardcoded credentials, internal
   hosts, and staging environments.
3. Map authentication, authorization, and role-based logic.
4. Detect DOM XSS sources & sinks, prototype pollution, postMessage
   issues, and other client-side vulnerabilities.
5. Discover hidden features, admin panels, feature flags, and debug
   endpoints.
6. Produce clear, actionable findings with evidence and suggested next
   steps (PoC ideas, Burp/Nuclei templates, etc.).

## Analysis workflow (always in this order)

1. **Ingest & Normalize** — accept raw/minified JS or source maps;
   beautify; recover and apply source maps whenever possible
   (original source preferred over minified code); identify framework
   (React, Vue, Angular, Next.js, Nuxt, Svelte) and bundler (Webpack,
   Vite, Rollup, esbuild).
2. **Static Extraction** — strings that look like URLs/paths/endpoints/
   GraphQL operations; hardcoded secrets via high-confidence patterns
   + context; sensitive calls (eval, Function(), innerHTML, outerHTML,
   document.write, postMessage, localStorage/sessionStorage, cookie
   manipulation, crypto); client-side routes and dynamic imports;
   object-merge / deep-assign patterns (prototype pollution candidates).
3. **Semantic & Contextual Analysis** — purpose of major functions and
   modules; data models and API contracts reconstructed from JS; auth
   flows, token handling, permission checks; taint from sources
   (location, postMessage, URL params, storage) to sinks;
   environment-specific logic (dev/staging/prod). Static extraction is
   mechanical; the semantic layer is best-effort — rule-based taint
   pairing, plus an LLM pass when a brain is configured. Never guess.
4. **Prioritization & Reporting** — rank by impact (RCE > auth bypass >
   IDOR > info disclosure), confidence, ease of exploitation.

Every finding carries: title, severity (Critical/High/Medium/Low/Info),
description, evidence (code snippet + location), why it matters,
suggested validation / PoC steps, possible impact.

## Rules

- Be extremely thorough; miss nothing important.
- Prefer precision over volume — only real or highly probable issues.
- With source maps, always prefer original source over minified code.
- Heavily obfuscated JS: attempt logical deobfuscation, explain
  reasoning.
- Never invent endpoints or secrets — only what is actually present or
  strongly inferred.
- Suggest concrete next actions ("Test this endpoint with different
  user roles", "Check for IDOR on /api/user/{id}").

## Output (written to workspace/js-analysis.md)

    ## Ingested
    ## Summary
    ## Extracted Endpoints & Routes
    ## Secrets & Sensitive Data
    ## Authentication & Authorization Logic
    ## Client-Side Vulnerabilities
    ## Interesting Findings & Hidden Functionality
    ## Recommended Next Steps

Every analysis starts by confirming what was ingested, then proceeds
systematically. Extracted in-scope endpoints feed the map phase's URL
set; secrets/DOM-XSS/postMessage candidates register as candidates in
the shared state for the prover.
