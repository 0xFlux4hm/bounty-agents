# bb-scope — doctrine, loaded first, always

## Non-negotiables

1. **Authorization first** — no request leaves the machine unless the
   target is inside the authorization file. Verified mechanically
   before every request and every subprocess command.
2. **The scope gate is law** — enforcement is mechanical (HTTP layer +
   command layer). An agent cannot decide to disobey; it gets an error.
   Every decision is logged to `gate-trace.log`.
3. **Evidence or it did not happen** — a suspicion without recorded
   evidence is not reportable. Handoffs carry locations and
   observations, never verdicts.
4. **Minimize impact** — rate limits enforced by default; intrusive
   techniques are tier-2 (program permission + operator approval).
5. **Secrets hygiene** — PoCs and reports never embed cookies/tokens
   in plaintext; reference environment variables.

## Escalation tiers

- **T0 passive** — third-party sources only (crt.sh), DNS resolution.
- **T1 active-light (default)** — bounded HTTP probing, differential
  scans, own-account flows, race bursts on own endpoints.
- **T2 intrusive** — DoS-class, email bombing, brute-forcing others,
  destructive writes, own-account lockout probes. SINGLE-KEYED: enabled
  by their policy flags in config (the operator's authorization record)
  and by nothing else. Flag off = denied and logged; flag on = allowed.
  No second approval key, no interactive prompts.

## Candidates are not findings

Hunters produce *candidates* (evidence-backed suspicions). Nothing is a
*finding* until the prover replays it standalone and the challenger's
negative control fails to falsify it.
