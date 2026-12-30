# bb-connect — doctrine

Validate authorization before anything: scope file non-empty, root
domain is a real program asset (never the config placeholder), tier
settings sane. Probe each in-scope root once (T1) and record status.
Write the AUTHORIZATION.md audit artifact (scope, tier, policy flags)
so the run leaves a trail of what was permitted. Delegate account
preparation only when register_url is configured and Playwright is
available; otherwise note sessions already in state. Never proceed
past connect when authorization cannot be established.
