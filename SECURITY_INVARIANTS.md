# Security invariants

Status as of 2026-08-15. Evidence is a named test in `daemon/test/` or a measurement in
`docs/AUDIT-2026-08-14.md`. Full statements live in `docs/SECURITY_GUARANTEES.md`; adversaries
and attack paths in `docs/THREAT_MODEL.md`.

| ID | Property | Status | Evidence |
|---|---|---|---|
| INV-001 | Recognized secret absent from rewritten eligible input | **Holds** for the 18 detector shapes, non-exempt tools, writable vault | `coverage.ts`, `hook-paths.ts`, `key-custody.ts` |
| INV-002 | Token cannot resolve at an unauthorized host | **Holds** | `boundary-wire.ts` 6/6 |
| INV-003 | Authorization precedes disclosure | **Holds** on the proxy path | `znxr-proxy.ts:66` — `meta()` before `resolve()` |
| INV-004 | Authorized provider receives the real secret | **Holds** | `boundary-wire.ts`, `egress-launch-e2e.ts` |
| INV-005 | Logs and events contain no recoverable plaintext | **Holds** | `key-custody.ts`; live audit + `blocked-prompts/` scanned clean (19 files, 0 raw matches) |
| INV-006 | Failure of required mediation cannot expose plaintext | **Broken** — deliberate fail-open; `restore` releases plaintext by design | `failsafe.ts`, `restore-guard.ts`. Changes with #283: a call carrying a detected secret will be **denied** |
| INV-007 | Token alone does not reveal the secret | **Holds for the token; broken for the system** — the token is a non-reversible HMAC, but the key sits beside the ciphertext | `key-custody.ts` reports the gap every run |
| INV-008 | Protection state is not overstated | **Holds as of 2026-08-15** | Claims re-scoped in #281; ceiling is `docs/SECURITY_GUARANTEES.md` |
| INV-009 | A process at the agent's UID cannot decrypt a vault entry | **BROKEN** — 914/914 entries decrypted, no daemon/proxy/hook | `key-custody.ts` · #114 → #283 → #282 |

**INV-009 is the invariant that matters.** It was not previously written down, which is how a
known "key co-located with ciphertext" note stayed a P1 hardening item instead of being
recognised as the product's central claim failing against its primary adversary. It is now
asserted on every test run and flips to a pass by itself when the key moves behind a UID
boundary.
