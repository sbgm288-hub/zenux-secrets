# Zenux security guarantees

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

**This file is the ceiling on every public claim.** If a sentence on the site, in the README,
in the dashboard, or in a sales conversation says more than this file supports, the sentence is
wrong — not this file.

Last verified: 2026-08-15, against `main` @ `b880d0c` and the live install on a Kali box.
Evidence for each line is either a named test in `daemon/test/`, or a measurement recorded in
`docs/AUDIT-2026-08-14.md`.

Five categories, and they never blur:

| | Meaning |
|---|---|
| **GUARANTEED** | Holds against the threat model in `docs/THREAT_MODEL.md`, with a test that fails if it breaks |
| **BEST EFFORT** | Usually holds; depends on something Zenux does not control. Never sell as a guarantee |
| **ASSUMPTION** | Zenux relies on this being true. If it is false, guarantees above may not hold |
| **KNOWN LIMITATION** | Does not hold today. Tracked with an issue number |
| **OUT OF SCOPE** | Zenux does not attempt this. Not a bug |

---

## GUARANTEED

Each of these holds against **A — prompt-injected agent** and **B — malicious agent**, the two
primary adversaries.

### G-1. A token is inert at a host it is not bound to.
The proxy compares `allowedHost` before it decrypts (`znxr-proxy.ts:66`). A token sent anywhere
else is left verbatim on the wire and a `REFUSED_HOST_MISMATCH` event is written.
*Evidence:* `test/boundary-wire.ts` — captured bytes at both destinations.

### G-2. Editing the vault's metadata cannot re-point a binding.
`token`, `type` and `allowedHost` are bound into the AES-GCM tag as AAD (`vault.ts:145`), so a
plain-JSON edit of `vault.db` makes decryption fail. The proxy withholds and records
`VAULT_TAMPERED` rather than resolving.
*Evidence:* `test/vault-aad.ts`, 32/32. Byte-identical AAD in Go and Node (#215).

### G-3. A private key never resolves at egress, at any host.
`znxr-proxy.ts:63`, and `type` is inside the AAD so the check cannot be edited away.

### G-4. A secret is never put on the wire in cleartext.
Resolution happens only on the TLS-terminated path (`znxr-proxy.ts:105`). Opt-out exists
(`ZNXR_ALLOW_CLEARTEXT=1`) and is off by default.

### G-5. The plaintext secret is not written to the audit log or the vault in the clear.
*Evidence:* `test/key-custody.ts` asserts it per issuance; the live audit has been scanned.

### G-6. The dashboard cannot be made to reveal a secret.
There is no resolve verb in the daemon API. `vault.list()` and `meta()` strip `enc`
(`vault.ts:392-403`). Rotation over HTTP was removed outright (#211) after being identified as
an unaudited substitution oracle.
*Evidence:* `test/rotate-guard.ts`, `test/localguard.ts`.

### G-7. Zenux sends nothing off the machine **in the default configuration**. `CONDITIONAL`
> **This guarantee acquired a condition on 2026-08-15 (#291) and may never again be stated
> unqualified.** The product users install now ships an opt-in cloud sync path. G-7 is true for
> a default install and false for an opted-in one, and no piece of copy may collapse that
> distinction.

**Default install — no data leaves.** No telemetry, no account, no phone-home. The vault, the
key and the proxy are local-only; both listeners bind `127.0.0.1` explicitly
(`znxr-daemon.ts:249`, `znxr-proxy.ts:208`).

**Opt-in is genuinely opt-in — verified, not assumed.** `cloudSyncFromEnv()` returns `null`
unless all three of `ZENUX_CLOUD_URL` / `ZENUX_CLOUD_TOKEN` / `ZENUX_CLOUD_DEVICE` are set.
Grepping the whole tree finds **no setter**: not `install.sh`, not `install.ps1`, not
`zenux-cli.sh`, not `znxr-connect`. It fails closed on partial configuration and refuses a
non-HTTPS endpoint. A user who never sets those variables is covered by the paragraph above.

**When enabled, what is transmitted is known.** It is a strict metadata projection, not the
audit row: an HMAC-derived event id, timestamp, event name, bounded `tool` / `secretType` /
`field` / `surface`, `secretLength`, destination `host`, an HMAC-derived `ZNXR_REF_` identifier,
and a device health/version snapshot. It does **not** carry credential plaintext, the masked
preview, the raw `ZNXR_` token, free-form audit metadata, file paths, project names, session
ids, or the local audit id. Covered by a daemon-side boundary test and a cloud API schema test.

**What is still open, and why this stays `CONDITIONAL` rather than `GUARANTEED`** (#293):

- Destination `host` plus `secretType` is a map of which services a developer authenticates
  against. That is real telemetry. It is disclosed accurately in the privacy policy, but it is
  **not modelled as an exposure surface** in `PLAINTEXT_EXPOSURE_MAP.md` or the threat model.
- `ZENUX_CLOUD_TOKEN` is used both as the bearer credential and as the HMAC key deriving every
  event id and `ZNXR_REF_`. One secret, two roles — whoever holds the bearer token can
  recompute every reference. Deliberate or incidental is undetermined.
- No adversary row exists for "attacker compromises the cloud tenant."

**This is a claim about Zenux's own behaviour, not about what an attacker can do.** It must
never be phrased as "secrets never leave your machine" — see KL-1.

### G-8. A degraded hook is never silent.
Every fail-open path funnels through `failOpen()` (`main.go:87`), which writes a `HOOK_ERROR`
event and, when even that write fails, emits a `systemMessage` the user sees directly.
*Evidence:* `test/degraded-visible.ts` (#266).

### G-9. Detection failures do not destroy the user's data.
When the vault refuses to seal, the match is left exactly as found rather than spliced out —
the call proceeds unprotected instead of silently deleting the user's credential
(`main.go:136-150`).

---

## BEST EFFORT

### BE-1. Another local user cannot use the proxy or read the dashboard API.
`lib/peercred.ts` reads the peer's uid from `/proc/net/tcp`. **Allows when the peer cannot be
determined** — non-Linux, `/proc` unreadable, row not found. Availability was chosen over a
check that cannot be made.

### BE-2. A tokenized credential resolves automatically for the agent's shell commands.
The hook prepends proxy env to a Bash command it modified (`main.go:214`). Does not apply to:
non-Bash tools, commands opening with a shell control operator, installs with no CA yet,
`ZNXR_AUTO_EGRESS=0`, or anything the agent chooses to `unset`. Node-native HTTP is no longer an
exception — see KL-11.

### BE-3. Recognized credentials are kept out of tool input.
Holds for the 19 detector shapes, on non-exempt tools, when the vault is writable. See KL-2.

---

## ASSUMPTIONS

If any of these is false, the guarantees above may not hold.

- **A-1. The user's UID is not already compromised by something other than the agent.** See KL-1
  for why this assumption is currently doing far more work than it should.
- **A-2. The machine has full-disk encryption**, or physical theft yields the vault.
- **A-3. The OS, Node runtime and Go toolchain are not backdoored.**
- **A-4. Claude Code invokes the configured hooks.** Zenux cannot verify a hook that was never
  called; `zenux verify` pushes a canary through the wiring precisely because of this (#214).
- **A-5. `~/.zenux` is on a local filesystem** — not a synced dotfile directory, not a network
  mount. Syncing `vault.key` off the box defeats everything.

---

## KNOWN LIMITATIONS

### KL-1. `BROKEN` — the master key is readable by the primary adversary. (#114, #283, #282)
`~/.zenux/vault.key` is the raw AES-256 key in mode 0600, and the adversary in the threat model
runs as the same UID. **Measured 2026-08-14: 914 of 914 live vault entries decrypted by ~20
lines of Node with no daemon, no proxy and no hook.** G-1 through G-4 are all bypassed by this
path, because none of them is on it.
*Evidence:* `test/key-custody.ts` reports this as a gap on every run.
**Consequence for copy:** no sentence may claim the agent cannot obtain a credential.

### KL-2. `LIMITED` — detection is shape-based.
Runtime string concatenation (#105), zero-width/bidi characters (#206), deeply nested tool input
(#205), credentials in images (#113), and any in-house format with no detector (#11) all pass
through. Four of the nine public demo scenarios are these, and they are runnable.

### KL-3. `LIMITED` — PostToolUse is observation, not prevention.
The tool has already run. It cannot undo side effects or erase upstream telemetry (#269).

### KL-4. `BROKEN` — Claude Code's own transcript holds the plaintext. (#256)
Every tool call is written to `~/.claude/projects/…jsonl` *before* any PreToolUse hook runs. No
hook can prevent a write that precedes hooks.

### KL-5. `NOT IMPLEMENTED` — there is no egress enforcement.
Proxy routing is env-var advisory. Nothing prevents a protected workload from opening a socket
directly. `NO_PROXY` exempts `localhost` by design. Invariant 3 of the original brief is not
implemented at any strength, and deliberately so until KL-1 is closed — see
`docs/AUDIT-2026-08-14.md` §E.

### KL-6. `LIMITED` — host binding is not full destination authorization. (#213)
Binding is hostname-only. Port, path, method, resource and account identity are not bound. An
allowed host is allowed for *every* operation the credential can perform there.

### KL-7. `LIMITED` — host-less credentials can be bound to an attacker-chosen host.
For a detector with no canonical provider host, `intendedHost()` falls back to "the single
co-located URL in this text" (`detect.go:361`). Canonical-host detectors are safe (#93).

### KL-8. `ASSUMED` — release artifacts are not signed. (#279)
`install.sh` fetches `z.tgz.sha256` from the same origin as `z.tgz`. That detects corruption,
not a compromised origin. **This becomes a hard blocker the moment the installer asks for root**
(#282).

### KL-9. `LIMITED` — Windows is untested and leaves the key with default ACLs. (#182, #263)

### KL-11. `RESOLVED` — Node-native HTTP and `fetch` are mediated. (#288, #134, #380)
Both causes are fixed and measured:
- **The Go/TS drift.** `NODE_USE_ENV_PROXY=1` was set only in the TypeScript hook, while a CLI
  install runs the **Go** binary. It is now set in both, and `daemon/test/proxy-env-precedence.ts`
  asserts it for each runtime so the drift cannot return.
- **The CONNECT assumption.** undici — and therefore native `fetch` — tunnels even an `http://`
  target through CONNECT and then speaks cleartext inside it, while the proxy TLS-handshaked
  every tunnel. It now serves the tunnel by what is actually in it.

Measured in `daemon/test/proxy-client-compat.ts` (13/13): Node `http.request` and Node native
`fetch` each withhold a credential from an unapproved destination **and** still carry ordinary
traffic. What remains limited is stated as its own boundary rather than as a Node problem: a
client that ignores proxy configuration entirely is not mediated, and neither is any non-HTTP
protocol.

---

## OUT OF SCOPE

Not defects. Zenux does not attempt these, and saying so is part of being honest about what it
is.

- **Data-loss prevention.** Zenux contains *credentials*, not arbitrary sensitive data. An agent
  writing a customer list to a file and mailing it is not in scope.
- **Root or kernel compromise.** A root attacker reads any process's memory.
- **Malicious Claude Code itself.** Zenux runs as its hooks. If the harness is hostile, it can
  decline to call them.
- **Physical attacks, cold boot, hardware implants.**
- **The correctness of the upstream provider's authorization.** Zenux decides *whether* a
  credential reaches a host, not what that host permits it to do.
- **Protecting credentials the agent legitimately needs in plaintext to function**, when the
  user has explicitly restored them (`znxr-restore`).

---

## How to use this file

1. Any user-facing sentence must map to a line above. If it maps to BEST EFFORT, it may not be
   phrased as a guarantee.
2. Anything under KNOWN LIMITATIONS must be discoverable by a prospect *before* they install —
   the landing page's Limits section is the mechanism.
3. When a limitation is fixed, it moves up with its test named. Nothing moves up without a test.
