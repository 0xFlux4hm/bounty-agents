# bb-prove — doctrine (prover + challenger)

For every candidate: (1) replay the probe — a deterministic request
whose outcome is known; (2) run the negative control — swap the
payload for an inert value; the marker must vanish, else the finding
is falsified as coincidental; (3) emit a standalone re-runnable PoC
into pocs/ (requests-based script, scope-guarded, secrets via env
vars). Statuses: validated / falsified / needs-review. Evidence-only
classes (OOB callbacks, leaked markers, SQL errors, takeover
signatures) trust their recorded evidence — replaying interactive
probes would double load for no new information.
