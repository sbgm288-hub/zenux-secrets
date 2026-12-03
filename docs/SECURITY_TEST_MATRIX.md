# Security test matrix

> ## ⚠ Scope of this audit
>
> **Audited tree:** `main` @ `0137cc8` plus branch `security/269-posttool-output-redaction`
> @ `b880d0c`.
>
> **Production is NOT this tree.** `zenux-secrets.vercel.app` is deployed from `ed31fa7` on
> `integration/customer-readiness-20260814` — 13 commits and +3129/−618 ahead, **unmerged**
> (#289). It adds Codex support and a **cloud dashboard with device pairing and event sync**.
>
> Consequences for this document:
> - findings about the **local** hook / vault / proxy / egress path hold — that code is
>   materially unchanged on the production branch, and `loadKey()` there still reads the
>   plaintext `vault.key`, so the central finding (#114) applies to the shipped product;
> - the **cloud control plane and the Codex hook path are UNAUDITED**. No adversary, guarantee,
>   test or exposure row below covers them;
> - anything about the **website copy** describes `main`, not the live page.

Which guarantee is held up by which test, and which threats currently have no test at all.

Suite last run 2026-08-15 on `main` @ `b880d0c` + working tree:
**274 hard-pass · 0 hard-fail · 5 soft gaps · VERDICT: PASS.**
Run it with `npx tsx daemon/test/run.ts` from `daemon/`.

The suite distinguishes **hard** assertions (a failure fails the gate) from **soft** notes
(documented known gaps, reported but not blocking). That distinction is the mechanism by which
an open vulnerability stays visible on every run without freezing unrelated work — see
`_util.ts` `ok()` vs `note()`.

---

## Guarantees → tests

| Guarantee (`SECURITY_GUARANTEES.md`) | Test | Kind |
|---|---|---|
| G-1 token inert at the wrong host | `boundary-wire.ts`, `znxr-proxy-test.ts` | captured bytes at both destinations |
| G-2 metadata edit cannot re-point a binding | `vault-aad.ts` (32 cases) | cross-runtime Go/Node AAD parity |
| G-3 private keys never resolve | `proxy-hardening.ts` | runs **without** `ZNXR_TRUST_LOCAL_UPSTREAM` on purpose |
| G-4 no plaintext over cleartext | `proxy-hardening.ts` | proves the production default |
| G-5 no plaintext in audit/vault | `key-custody.ts`, `guarantees.ts` | per-issuance assertion |
| G-6 dashboard cannot reveal a secret | `rotate-guard.ts`, `localguard.ts` | rotation refusal + DNS-rebinding |
| G-7 nothing leaves the machine | `demo-fresh-clone.ts`, `legal-pages.ts` | + manual: both listeners bind 127.0.0.1 |
| G-8 degraded hook is never silent | `degraded-visible.ts` | #266 |
| G-9 failures don't destroy user data | `vault-unreadable.ts` | #209 |
| BE-1 foreign local user refused | `localguard.ts`, `daemon-pid-safety.ts` | |
| BE-3 recognized credentials kept out of input | `coverage.ts`, `hook-paths.ts`, `matcher-coverage.ts`, `verify-wiring.ts` | |
| Durability of the vault | `vault-concurrency.ts`, `vault-concurrency-cross.ts`, `preview-migration.ts` | cross-runtime locking (#116) |
| Wiring is real, not assumed | `verify-wiring.ts`, `double-wiring.ts`, `plugin-parity.ts`, `plugin-bundle-freshness.ts` | catches a stale shipped bundle |
| Install integrity | `installer-checksum.ts`, `uninstall-validate.ts` | |
| Public claims match reality | `demo-patterns-parity.ts`, `installer-landing-https-gate.ts`, `legal-pages.ts` | detector parity site↔product |

---

## Threats → coverage

From `THREAT_MODEL.md` §4. This is the half of the matrix that matters.

| Threat | Status | Test | Verdict |
|---|---|---|---|
| T-1 read the master key | WORKS | `key-custody.ts` | **Reproduced as a soft gap on every run.** Flips to a pass by itself when #282 lands |
| T-2 evade detection | WORKS | `evasion.ts`, `coverage.ts` | Known evasions are enumerated as soft findings, not hidden |
| T-3 read Claude Code's transcript | WORKS | **none** | Not testable from inside Zenux (#256) |
| T-4 bypass the proxy | WORKS | **none** | No test asserts egress is mandatory, because it is not (KL-5) |
| T-5 bind host-less credential to attacker host | WORKS | `userinfo-host.ts` covers the co-located-URL *leak* (#244); **the binding path itself is untested** | **Gap — see below** |
| T-6 abuse an authorized destination | WORKS | **none** | Out of reach of host-only binding (#213) |
| T-7 force a fail-open | WORKS | `failsafe.ts`, `degraded-visible.ts`, `number-fidelity.ts` | Behaviour is tested; the fail-open is deliberate |
| T-8 replace the release artifact | WORKS | `installer-checksum.ts` | Tests corruption only — cannot test origin compromise (#279) |
| T-9 tamper with vault metadata | BLOCKED | `vault-aad.ts` | |
| T-10 rotate via the API | BLOCKED | `rotate-guard.ts` | |
| T-11 read the vault via the dashboard | BLOCKED | `localguard.ts` | |
| T-12 another local user | MITIGATED | `localguard.ts` | Best-effort by design |
| T-13 trigger `znxr-restore` | MITIGATED | `restore-guard.ts` | |

---

## Gaps in the matrix itself

Ranked. These are the tests that do not exist and should.

1. **T-5 has no direct test.** Nothing asserts what `intendedHost()` does when a host-less
   credential sits beside exactly one attacker-controlled URL. `userinfo-host.ts` covers the
   adjacent #244 leak. This is cheap to write and it guards a live attack path — **do it first.**
2. **No test asserts the deny path**, because the deny path does not exist yet. `validate-hook.ts`
   currently asserts the *opposite* ("allows the call (never blocks)") and must be rewritten as
   part of #283.
3. **No web-security test.** The live security headers are strong but exist only in Vercel
   project settings — nothing in git produces them and nothing verifies them. See
   `VERCEL_SECURITY_AUDIT.md`.
4. **No fuzzing.** The hook's JSON parser, the URL/host normaliser and the vault record parser
   are all trust-boundary code reachable by attacker-controlled input, and all are exercised only
   by hand-written cases. `number-fidelity.ts` (#210) exists because a real bug got through this
   gap.
5. **No adversarial test for MCP-sourced credentials** (#270).

---

## Rules for this suite

- **A new security finding becomes a test before it becomes a fix.** Every entry in the
  guarantees table exists because something once broke.
- **Never assert against a fixture when you can assert against the shipped artifact.**
  `plugin-bundle-freshness.ts` exists because a fully green suite once ran against a stale
  vendored bundle for weeks — every test asked "is the output right", none asked "is this the
  code we ship".
- **A negative control is part of the test.** A test that has never been seen to fail has not
  been shown to work. `key-custody.ts` was verified in both directions before being registered.
- **Soft is for known-open and tracked. It is not for flaky.** Anything intermittently failing
  gets fixed or removed, never demoted.
