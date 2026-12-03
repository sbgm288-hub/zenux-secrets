# Zenux execution roadmap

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

Ordered by dependency first, security value second. Written 2026-08-15 from
`docs/AUDIT-2026-08-14.md`, `THREAT_MODEL.md` and `SECURITY_GUARANTEES.md`.

**The organising principle:** one finding dominates everything else. The vault master key is
readable by the adversary (KL-1 / T-1), which means every other control is bypassable by a path
that does not touch it. Until that is closed, new enforcement layers add cost without adding
protection. Phase 28 of the original brief states the test — *if every control above this fails,
what does this layer independently prevent?* — and applied honestly it puts key custody first
and everything else after.

---

## Stage 0 — done

| ID | Work | Status |
|---|---|---|
| S0-1 | Full architecture audit, threat model, guarantees, exposure map, test matrix | ✅ `docs/` |
| S0-2 | Public claims re-scoped to what the implementation supports (#281) | ✅ headline, footer, OG card, limits row |
| S0-3 | OG card source committed + reproducible (`og-card.html`, `build-og.sh`) | ✅ with a render guard, fail-first proved |
| S0-4 | `key-custody.ts` — permanent regression test for T-1 | ✅ registered, verified in both directions |
| S0-5 | Failure posture decided: fail closed on detection, open otherwise (#283) | ✅ recorded |
| S0-6 | Broker round-trip spike: +0.9 ms at production vault scale | ✅ latency de-risked |

---

## Stage 1 — key custody `P0`

The only stage that changes the product's central security property.

### T1-1 · Unlock UX design (#114c) — **DONE 2026-08-15**
**Design:** [`docs/design/114c-unlock-ux.md`](design/114c-unlock-ux.md), tracked as #301.
**Decided: fail closed on detection.** A call carrying a detected credential is denied while the
broker is locked or down; every other call is untouched. Deny strings, the four-state table, and
the headless/CI answer are all written. **#283 is unblocked.**
**Threat:** none directly. **Why first:** it determines whether Stage 1 is adoptable at all.
The discriminating test for any proposal: *is there a step the agent, running as this UID,
cannot perform?* A passphrase in env, in a file, or in an auto-unlocked keyring fails it and is
obfuscation.
**Deliverable:** the unlock command, when it prompts, what the deny message says, and the CI /
headless answer. Written down before code.
**Risk if skipped:** U-3 in `REAL_USER_WORKFLOWS.md` — the biggest adoption risk in the plan.

### T1-2 · Move issuance off the direct-key path (#283)
**Threat:** prerequisite for T-1. **Current weakness:** `hook-go/vault.go:133` reads the key and
does its own AES-GCM, so the key cannot be sealed while the hook needs it.
**Design:** hook → `unix:…/broker.sock` → `issue`. Issue-only verb set; `SO_PEERCRED` on accept.
Detection stays in the hook (pure regex, no key), so the socket is touched **only when a
credential is present** — the unmatched path keeps today's 3 ms and needs no broker at all.
**Measured:** +0.9 ms on the matched path at 914 entries. Not the constraint.
**Failure behaviour:** match + broker unreachable → `permissionDecision: "deny"`, input returned
unmodified. No match → `{}`, no socket call.
**Compatibility:** `validate-hook.ts:33` currently asserts the product *never* blocks. Rewrite it
deliberately, in a commit that says the failure posture changed.
**Rollback:** the hook keeps the direct-key path behind a flag until the broker has run a full
release cycle.

### T1-3 · Seal the key (wire `keyring.ts` into `vault.ts`) — the original "114a"
**Threat:** T-1, partially. **Design:** already written and tested — scrypt N=2^15, r=8, AES-GCM,
atomic write, round-trip-verified migration.
**Migration:** run `migrateLegacyKey` against a **copy** of the real 914-entry vault; prove
`unseal` round-trips; only then `dropLegacyPlaintextKey`. Losing this key makes every `ZNXR_`
token already in the user's files permanently unresolvable.
**Residual risk:** `ptrace_scope=0` means a same-UID process can still lift the key from daemon
memory. **This step alone is `BEST EFFORT`, never a guarantee.** Say so in the docs the day it
ships.

### T1-4 · Separate UID broker (#282)
**Threat:** T-1, fully. **Design:** `useradd -r zenux`; `vault.db`, `vault.key.enc`, `ca.key`
owned 0600 by `zenux`; unit runs `User=zenux`.
**Done when:** `cat vault.key*` as the agent's UID is denied; `ptrace` against the broker is
denied *with `ptrace_scope=0` set*, proving the UID and not the sysctl is doing the work;
`key-custody.ts` reports zero gaps and its note is promoted to `ok()`.
**Blocked on:** T1-3, and on #279 — an installer that asks for root cannot keep fetching its
checksum from the artifact's own origin.

### T1-5 · Signed release artifacts (#279)
**Threat:** T-8 / adversary K. Promoted from P1 to a hard blocker by the decision to take root
at install.

---

## Stage 2 — close the cheap live bypasses `P1`

Independent of Stage 1. Each is small and each closes a path that works today.

| ID | Work | Threat | Notes |
|---|---|---|---|
| T2-1 | Bound `intendedHost()`'s co-located-URL fallback | T-5 | **Write the test first** — the binding path has no direct coverage today (`SECURITY_TEST_MATRIX.md` gap 1) |
| T2-2 | PostToolUse output rewrite before model consumption (#269) | KL-3 | Narrows exposure ⑨ |
| T2-3 | Credential ingress via MCP / hosted tools / resumed sessions (#270) | Adversary D | New *sources*, not new sinks |
| T2-4 | Fix Windows (#263, #182) | KL-9 | Currently ships broken |
| T2-5 | Security headers into `vercel.json` + a test | V-1 | Posture exists only in Vercel settings, untested |

---

## Stage 3 — honesty infrastructure `P1`

Cheap, and it protects the thing the product actually sells.

| ID | Work | Why |
|---|---|---|
| T3-1 | Test that fails if a Limits-section issue number is closed | W-2 — a stale limits row makes every other row suspect |
| T3-2 | "Is it on?" section + `zenux verify` as an operational habit | W-1 — "working, nothing yet" and "silently broken" must never render alike |
| T3-3 | State the detector count (18) in the mechanism section | W-3 |
| T3-4 | Fuzz the hook JSON parser, host normaliser, vault record parser | Test matrix gap 4 — #210 was a real bug that got through this gap |

---

## Stage 4 — only after Stage 1 `P2`

**Do not start these now.** Each becomes worth building the moment the key is behind a UID
boundary, and is close to worthless before.

| ID | Work | Unblocked by |
|---|---|---|
| T4-1 | OS egress enforcement (netns / nftables / cgroup-BPF / Landlock) | T1-4. Until then it prevents nothing the attacker cannot route around by holding plaintext |
| T4-2 | Destination authorization beyond hostname (#213) | T1-4 |
| T4-3 | Containment-Box visual identity + redesign | T1-4 — the diagram is only true once the boundary exists |
| T4-4 | Vault storage format, if scale demands it (#284) | Nothing; revisit at a few thousand entries |
| T4-5 | Second agent host — Cursor, Copilot CLI (#278) | Stage 1; do not multiply hosts before the core property holds |

---

## Explicitly not planned

- **Data-loss prevention.** Out of scope, and chasing it turns a credential product into a bad DLP one.
- **`CredentialCapability` token redesign.** Migrates 914 live entries and tokens already in
  users' files, and does not touch key custody. The current deterministic-HMAC + AAD design is sound.
- **Splitting Controller / Policy / Audit / Dashboard into separate processes.** One split earns
  its complexity: key material vs. everything else.
- **Enterprise features** — fleet management, policy distribution, SSO. Not before Stage 1.

---

## The one-line version

> Close the key custody gap. Then enforce egress. Then redesign the site around a boundary that
> actually exists. Nothing before the key is worth much, and nothing after it is honest without it.
