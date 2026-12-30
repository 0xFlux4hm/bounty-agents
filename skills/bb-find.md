# bb-find — doctrine (hunters)

Adapt first: WAF fingerprinting and pacing strategy before hunting.
Hunt in this order: open redirect (all bypass variants), CORS
(reflection, subdomain-suffix, null origin), 403 bypass (extensions,
path normalization, verb tampering), XSS canary reflection (dalfox
takes over when installed), SSRF via OOB-labelled probes, cache
deception on owned sessions, host-header variants on reset flows,
SQLi (error markers first, bounded time-based second), LFI
(dot-segments, encoded, null-byte, /_nuxt/@fs), cookie flags,
email enumeration, IDOR (swap, pollution, ../, extension, verb,
old versions), reset-email pollution, race (own account, 8-burst),
login SQLi + canary. Candidates are written with evidence; verdicts
belong to the prover, not the hunter.
