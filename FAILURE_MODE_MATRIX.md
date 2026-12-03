# Failure-mode matrix — baseline

> **Updated 2026-08-15.** The PreToolUse semantics below change with #283: a call carrying a
> *detected* secret will FAIL CLOSED (`permissionDecision: "deny"`) when the broker is
> unreachable or locked, while a call with no detected secret continues to fail open and never
> contacts the broker at all. Everything else in this table stands. Full posture:
> `docs/SECURITY_GUARANTEES.md`, `docs/ROADMAP.md` T1-2.

| Failure | Semantics |
|---|---|
| PreToolUse timeout/exception | Fail open; unchanged input may execute |
| PostToolUse detection | Observe after execution |
| Daemon/proxy unavailable | Client/path-dependent degraded behavior |
| Vault unavailable | Relevant paths can leave plaintext unchanged |
| CA absent/untrusted | TLS interception unavailable to affected clients |
| Systemd false success | Connector falls back after health check |
| Restore invoked | Plaintext intentionally written; weak authorization |
| Audit failure/forgery | Evidence loss; not enforcement |
