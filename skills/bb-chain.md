# bb-chain — doctrine

Chain only validated findings, never candidates. Patterns:
redirect+xss (same host) -> phishing-to-execution; idor+xss ->
account takeover; lfi+any -> log-poisoning/RCE potential;
ssrf+internal -> metadata exposure; cookie-flags+xss -> session
theft amplification; email-pollution -> ATO path. Each chain records
the finding ids, the composed attack steps, and combined impact.
Chains raise severity honestly: composition, not exaggeration.
