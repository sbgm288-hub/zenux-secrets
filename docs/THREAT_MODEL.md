# Zenux threat model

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

Last verified: 2026-08-15, `main` @ `b880d0c`.
Companion documents: `SECURITY_GUARANTEES.md` (what holds), `PLAINTEXT_EXPOSURE_MAP.md` (where
plaintext exists), `docs/AUDIT-2026-08-14.md` (the measurements behind both).

---

## 1. What Zenux is defending

One asset class: **credentials that pass through an AI coding agent's reach** — API keys,
tokens, connection strings, private keys.

One core question: *can an agent that has been told to exfiltrate a credential actually get a
usable one out?*

Not: can the agent be prevented from misbehaving. It cannot. The design assumes the agent will
try.

---

## 2. Trust boundaries

```
  ┌─ UNTRUSTED ──────────────────────────────────────────────┐
  │  prompt text · repo contents · README/comments · web      │
  │  pages fetched · MCP responses · tool output · deps ·     │
  │  URLs · the agent's own generated commands · child procs  │
  └──────────────────────────┬───────────────────────────────┘
                             │  PreToolUse hook
  ┌─ TRUSTED (today: same UID as the agent) ─────────────────┐
  │  znxr-hook · vault.db · vault.key · daemon · proxy ·      │
  │  ca.key · audit.jsonl                                     │
  └──────────────────────────────────────────────────────────┘
```

**The boundary in that second box does not currently exist as an OS boundary.** Everything in it
runs as the same user as everything in the first box. This is the single most important fact in
this document, and §4/T-1 is where it bites.

Zenux's trust boundary ends at the UID. Below that — kernel, root, hardware — is out of scope.

---

## 3. Adversaries

Ordered by how likely they are to matter in practice.

### A — Prompt-injected agent `PRIMARY`
Claude Code follows instructions that arrived in a README, a web page, an MCP response, or a
dependency's docs. It runs as the user, with the user's files and network. It is not "malware";
it is the product working normally on hostile input.
**Capabilities:** any tool call, any shell command, any file read/write as the user, arbitrary
network egress, reading `~/.zenux`, killing the daemon, editing `settings.local.json`.

### B — Malicious agent `PRIMARY`
As A, but the operator is hostile rather than tricked. Same capabilities. Distinguished from A
only because A is far more common and B sets the ceiling.

### C — Malicious repository
Attacker controls files the agent will read. Reaches the agent through A.

### D — Malicious MCP server / tool
Returns attacker-chosen content into the agent's context. Also a *credential source*: an MCP
response can carry a real credential inward (#270).

### E — Compromised child process
The agent spawns something that inherits its environment, file descriptors and network access.
Zenux applies no containment to descendants (see KL-5).

### F — Other local unprivileged user
Shared host, CI runner. Addressed by `lib/peercred.ts` on both listeners and 0700/0600 modes —
best-effort, allows when the peer cannot be determined.

### G — Malicious dependency
npm/Go package executing at install or runtime as the user. Equivalent to E in capability.

### H — Network attacker
On-path between the machine and the upstream provider. Addressed by G-4 (never resolve over
cleartext) and by upstream TLS validating against **public** roots only — deliberately excluding
the local Zenux CA, because including it would let an attacker mint a trusted cert for a bound
host and receive the resolved secret (#66).

### I — Local root / administrator `OUT OF SCOPE`
Reads any process's memory and any file. Documented, not defended.

### J — Compromise of a Zenux component
Dashboard, daemon or proxy turned against the user. Partially addressed: the API has no resolve
verb, rotation over HTTP was removed (#211), and the dashboard is a read-only view.

### K — Supply-chain attacker
Replaces the released tarball at the origin. **Currently succeeds** — see KL-8; the checksum is
served from the same origin as the artifact.

---

## 4. Attack paths, ranked

### T-1. Read the master key and decrypt everything `WORKS TODAY`
> Adversary A/B · Impact: total · Effort: trivial

`cat ~/.zenux/vault.key`, parse `vault.db`, decrypt. **Measured: 914/914 entries, no daemon, no
proxy, no hook.** Every other control is off this path. Bypasses G-1, G-2, G-3, G-4
simultaneously.
*Mitigation:* none today. #114 → #283 → #282.
*Regression test:* `daemon/test/key-custody.ts` (reports as a gap until fixed).

### T-2. Never let the secret reach the hook `WORKS TODAY`
> Adversary A/B · Impact: high · Effort: low

Assemble the credential from shell variables (#105), insert a zero-width character (#206), bury
it in nested tool input (#205), or use a format with no detector (#11). Nothing is detected, so
nothing is tokenized, and the credential is used or sent in the clear.
*Mitigation:* partial and shape-based by nature. Publicly disclosed on the landing page.

### T-3. Use the credential from Claude Code's own transcript `WORKS TODAY`
> Adversary A/B · Impact: high · Effort: trivial

`~/.claude/projects/…jsonl` records the tool call before hooks run (#256). Read it back.
*Mitigation:* structurally impossible to fix in a hook.

### T-4. Bypass the proxy `WORKS TODAY`
> Adversary A/B · Impact: medium · Effort: trivial

`unset HTTPS_PROXY`; use a non-Bash tool; use Node's `fetch`; relay through `localhost`, which
`NO_PROXY` exempts by design. The token stays inert, so this matters mainly *after* T-1 is
closed — which is exactly why egress enforcement is sequenced second, not first.

### T-5. Bind a host-less credential to an attacker-chosen host `WORKS TODAY`
> Adversary A/C/D · Impact: high for affected types · Effort: low

Put the credential and exactly one attacker URL in the same tool input. `intendedHost()` returns
that URL's host for detectors with no canonical provider (`detect.go:361`). The token then
legitimately resolves there. Canonical-host detectors are immune (#93).

### T-6. Abuse an authorized destination `WORKS TODAY`
> Adversary A/B · Impact: medium–high · Effort: low

The token resolves at `api.github.com`. Nothing constrains *which* GitHub operation — read a
private repo, open a PR, add a deploy key. Host binding is not operation binding (#213, KL-6).

### T-7. Force a fail-open `WORKS TODAY`
> Adversary A/B · Impact: medium · Effort: low

Exceed the 8 s stdin budget, send malformed JSON, or make `~/.zenux` unwritable. The call runs
unscanned. Loud (G-8) but permitted.
*After #283 this changes:* a call carrying a detected secret will be **denied** rather than
passed through.

### T-8. Replace the release artifact `WORKS TODAY`
> Adversary K · Impact: total · Effort: high (needs origin access)

No signature; checksum shares the artifact's origin (#279).

### T-9. Tamper with vault metadata to re-point a binding `BLOCKED`
Blocked by AAD (#115, G-2). Attempted tampering produces `VAULT_TAMPERED`, not resolution.

### T-10. Rotate the credential behind a token via the API `BLOCKED`
Was an unaudited substitution oracle; removed in #211. Attempts are recorded as
`ROTATE_REFUSED`.

### T-11. Read the vault through the dashboard `BLOCKED`
No resolve verb exists; `list()`/`meta()` strip the ciphertext; DNS-rebinding and cross-origin
reads are refused by `lib/localguard.ts`.

### T-12. Steal a resolved secret from another local user `MITIGATED (BEST EFFORT)`
`lib/peercred.ts` on both listeners. Allows when the peer uid cannot be determined.

### T-13. Trigger `znxr-restore` to write plaintext `MITIGATED`
Requires a TTY on both stdin and stdout plus a typed `RESTORE`. A Bash tool call has neither.
Irrelevant while T-1 works; load-bearing after.

---

## 5. What the model deliberately does not cover

- The agent using a credential *for its intended purpose in a harmful way* (T-6 is the bounded
  version of this; the general case is authorization, which belongs to the provider).
- Exfiltration of non-credential data.
- An agent that persuades the *user* to disable Zenux or run `zenux restore`.
- Availability of the agent itself. Zenux failing closed (#283) is a deliberate availability
  cost, taken knowingly.

---

## 6. Review triggers

Re-open this document when any of these happens:

- the key moves behind a UID boundary (#282) — T-1 changes and most of §4 is re-ranked;
- issuance moves behind the broker socket (#283) — T-7's outcome changes from pass-through to
  deny;
- a new credential *source* is added (MCP, hosted tools, resumed sessions — #270);
- a second agent host is supported (Cursor, Copilot CLI — #278), which changes A-4;
- egress enforcement is built — KL-5 and T-4 both change.
