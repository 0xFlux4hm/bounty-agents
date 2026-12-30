"""Non-negotiables — loaded BEFORE any other instruction in every run.

These mirror the BugBunny working principle layer 1: the orchestrator
carries them first, every agent's doctrine includes them, and the LLM
brain prefixes them to every system prompt. They are rules of engagement,
not suggestions.
"""

NON_NEGOTIABLES = [
    ("Authorization first",
     "No request leaves this machine unless the target is inside the "
     "authorization file (config scope). Authorization is verified "
     "mechanically before every request and every subprocess command."),
    ("The scope gate is law",
     "Scope enforcement is mechanical (HTTP layer + command layer), not "
     "behavioral. An agent cannot decide to disobey — it receives an "
     "error. Every gate decision is logged to gate-trace.log."),
    ("Evidence or it did not happen",
     "A suspicion without recorded evidence is not reportable. A finding "
     "without a replayed probe and a surviving negative control is not "
     "validated. Handoffs carry locations and observations, never "
     "verdicts."),
    ("Minimize impact",
     "Rate limits are enforced by default; intrusive techniques are "
     "tier-2 and require program permission AND operator approval; "
     "DoS-class testing stays off unless explicitly unlocked."),
    ("Secrets hygiene",
     "Generated PoCs and reports never embed session cookies or tokens "
     "in plaintext — they reference environment variables instead."),
]

NON_NEGOTIABLES_TEXT = "\n".join(
    f"{i + 1}. {name}: {text}" for i, (name, text)
    in enumerate(NON_NEGOTIABLES))
