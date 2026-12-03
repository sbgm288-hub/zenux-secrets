# Zenux security documentation

> ## ⚠ Scope of this audit
>
> **Audited tree:** `main` @ `14dcdbf` — the #291 merge, which is the first commit where `main`
> is the code production actually runs. Until 2026-08-15 it was not: production had been serving
> `ed31fa7` from an unmerged branch since 08-14 (#289), so every document here was originally
> written against a tree no user had.
>
> **Two things on this tree are still UNAUDITED.** The merge brought in a **cloud control plane**
> (device pairing, event ingest, hosted dashboard auth) and the **Codex hook path**. Neither has
> an adversary row, a guarantee, an exposure entry, or a test-matrix line anywhere below — see
> #293. Merging made them official; it did not make them audited.
>
> What was checked before merging, and holds: cloud sync is **opt-in and off by default**
> (`cloudSyncFromEnv()` returns `null` unless all three `ZENUX_CLOUD_*` vars are set, and nothing
> in the tree sets them), and `api/vault.js` reads ingested events rather than the vault.
>
> Consequently `G-7` — "Zenux sends nothing off the machine" — is **conditional, not absolute**.
> True in the default configuration. False once a user opts in. Any unqualified phrasing of it is
> now a false claim.

Written 2026-08-14/15 from a full audit, and re-verified against the merged tree on 2026-08-15.
Everything here is derived from the code and from measurements on a live install — not from
README text, dashboard status, or prior design notes.

## Read in this order

| Document | Answers |
|---|---|
| **[SECURITY_GUARANTEES.md](SECURITY_GUARANTEES.md)** | What Zenux actually promises. **The ceiling on every public claim** |
| **[THREAT_MODEL.md](THREAT_MODEL.md)** | Who the adversary is, and the ranked attack paths |
| **[PLAINTEXT_EXPOSURE_MAP.md](PLAINTEXT_EXPOSURE_MAP.md)** | Every place a real credential exists in the clear |
| **[AUDIT-2026-08-14.md](AUDIT-2026-08-14.md)** | The full audit and its decisions (A–N) |
| **[SECURITY_TEST_MATRIX.md](SECURITY_TEST_MATRIX.md)** | Which guarantee is held up by which test, and what has no test |
| **[REAL_USER_WORKFLOWS.md](REAL_USER_WORKFLOWS.md)** | How Zenux gets turned off, and by what |
| **[ROADMAP.md](ROADMAP.md)** | What to build, in what order, and what not to build yet |
| **[WEBSITE_AUDIT.md](WEBSITE_AUDIT.md)** | Claims, structure, and why the redesign is deferred |
| **[VERCEL_SECURITY_AUDIT.md](VERCEL_SECURITY_AUDIT.md)** | The five deployed properties |

Two more live in [`readiness/`](readiness/), carried in by the #291 merge:

| Document | Answers |
|---|---|
| **[readiness/CLAIM_EVIDENCE_MATRIX.md](readiness/CLAIM_EVIDENCE_MATRIX.md)** | Every public claim, its verdict, and the evidence behind it |
| **[readiness/ACTUAL_ARCHITECTURE.md](readiness/ACTUAL_ARCHITECTURE.md)** | The short-form architecture, including the Codex contract |

Short-form summaries live at the repo root (`SECURITY_INVARIANTS.md`, `MEDIATION_MATRIX.md`,
`FAILURE_MODE_MATRIX.md`, `ZENUX_FOUNDATION_FINDINGS.md`, `BASELINE_RUNTIME_STATE.md`) and are
kept consistent with these.

There is deliberately **no** second architecture document and **no** second claim matrix. Both
existed until 2026-08-15 — a root `ACTUAL_ARCHITECTURE.md` and `CLAIM_EVIDENCE_MATRIX.md`
alongside the `readiness/` pair — with different content under the same names. They were
consolidated into the `readiness/` versions, which were the more current of each. A product
whose pitch is not overstating itself cannot maintain two descriptions of itself that are free
to disagree.

## The one thing to know

The vault master key sits in `~/.zenux/vault.key`, mode 0600, owned by the user — and the
adversary in the threat model **is** that user's AI agent. Measured 2026-08-14: **914 of 914**
live vault entries decrypted by ~20 lines of Node with no daemon, no proxy and no hook.

Host binding, AAD, the private-key rule, the peer-UID checks and the TTY gates are all correct,
all tested, and none of them is on that path. `daemon/test/key-custody.ts` asserts this on every
run and flips to a pass by itself when the key moves behind a UID boundary.

Everything in `ROADMAP.md` is ordered around closing it: **#114 → #283 → #282.**

## Where the brief's 17 required outputs live

The audit brief asked for 17 named documents. Nine exist under those names. The rest are
**folded into an existing document on purpose**, not skipped — `AUDIT-2026-08-14.md`'s J-section
argued against document proliferation on the grounds that duplicate documents drift apart, and
2026-08-15 proved the point when a merge produced two `CLAIM_EVIDENCE_MATRIX.md` files with
different content. Every fold is named here so a reader can tell a decision from an omission.

| Required output | Where it is | |
|---|---|---|
| `CURRENT_ARCHITECTURE.md` | `readiness/ACTUAL_ARCHITECTURE.md` | folded — same document, existing name |
| `THREAT_MODEL.md` | `THREAT_MODEL.md` | exists |
| `PLAINTEXT_EXPOSURE_MAP.md` | `PLAINTEXT_EXPOSURE_MAP.md` | exists |
| `SECURITY_INVARIANTS.md` | `/SECURITY_INVARIANTS.md` | exists (repo root) |
| `SECURITY_GAPS.md` | `AUDIT-2026-08-14.md` §C/§D + `SECURITY_TEST_MATRIX.md` | folded — gaps belong beside the guarantee they break and the test that misses them |
| `RESEARCH_NOTES.md` | `AUDIT-2026-08-14.md` §E | folded — the only substantial research was the runtime-enforcement question |
| architecture ADRs | `AUDIT-2026-08-14.md` §I, `docs/AUDIT-2026-08-14.md` decisions I-1 / P0-3 | folded — decisions recorded with their reasoning and date |
| `SECURITY_GUARANTEES.md` | `SECURITY_GUARANTEES.md` | exists |
| `SECURITY_TEST_MATRIX.md` | `SECURITY_TEST_MATRIX.md` | exists |
| `IMPLEMENTATION_PLAN.md` | `ROADMAP.md` | folded — one ordered plan, not a plan and a roadmap that can disagree |
| `REAL_USER_WORKFLOWS.md` | `REAL_USER_WORKFLOWS.md` | exists |
| `PRODUCT_SECURITY_PLAN.md` | `ROADMAP.md` + `AUDIT-2026-08-14.md` §G/§K | folded |
| `WEBSITE_AUDIT.md` | `WEBSITE_AUDIT.md` | exists |
| `WEBSITE_INFORMATION_ARCHITECTURE.md` | `WEBSITE_AUDIT.md` | folded |
| `ZENUX_DESIGN_SYSTEM.md` | `WEBSITE_AUDIT.md` (direction only) | **deliberately not built** — see below |
| `VERCEL_SECURITY_AUDIT.md` | `VERCEL_SECURITY_AUDIT.md` | exists |
| final prioritized execution roadmap | `ROADMAP.md` | exists |

`ZENUX_DESIGN_SYSTEM.md` is the one real refusal. The brief's centrepiece is a "Containment Box"
visual asserting that unauthorized credential material does not leave the boundary. **That
boundary does not exist yet** — `main` has no egress enforcement a bypassed hook cannot walk
around, and the vault key is readable by the agent's own UID (#114). Building the visual system
that dramatises containment before the containment is real would produce exactly the artefact
this product's positioning forbids: a metaphor claiming more than the implementation supports.
The brief says so itself. Direction is recorded in `WEBSITE_AUDIT.md`; the system gets built
after Stage 1 of `ROADMAP.md`.

## Rules these documents follow

- Every claim is labelled `GUARANTEED` / `BEST EFFORT` / `ASSUMPTION` / `KNOWN LIMITATION` /
  `OUT OF SCOPE`. The categories never blur.
- A security property is not "true" because a comment, a test name, or the dashboard says so.
- A test that has never been seen to fail has not been shown to work.
- Detection is not enforcement. Encryption is not isolation. Proxy routing is not mandatory
  egress. Destination authorization is not operation authorization. UI status is not protection.
