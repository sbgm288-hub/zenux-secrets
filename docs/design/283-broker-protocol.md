# T1-2 / #283 — broker protocol design

**Status:** design only. No code. Written 2026-08-16 against shipped `0.2.4` and `main` @ `1c4a818`.
**Depends on:** #301/#302 (unlock UX, four states, deny strings, fail-closed-on-detection — settled).
**Blocks:** T1-3 (seal the key) → #282 (separate UID) → INV-009 flips to HOLDS.

`docs/design/114c-unlock-ux.md` settled *what the user experiences*. This settles *what crosses
the socket*. It exists because R2 forbids starting with code, and because the protocol is the part
where a mistake becomes a permanent capability grant.

---

## 0. The correction this design starts from

`ROADMAP.md` T1-2 currently reads: *"hook → `unix:…/broker.sock` → `issue`. Issue-only verb set;
`SO_PEERCRED` on accept."* That last clause is doing work it cannot do, and building to it would
be R4 in its purest form.

**`SO_PEERCRED` proves which UID connected. It cannot separate the agent from the user, because
they are the same UID — before #282 and after it.** Post-#282 the *broker* moves to a `zenux` UID,
but every caller worth distinguishing (the user running `zenux unlock`, the agent running a tool)
still arrives as UID 1000. Peercred is therefore useful for exactly one thing — rejecting
connections from *other* users on a shared box — and for nothing else in this threat model.

So T1-2's honest framing is **attack-surface reduction, not authorization**: the hook stops
holding the key, and the verb set is made too small to be worth attacking. Any document that
describes it as an authorization boundary is overstating it, and `INV-008` forbids that.

---

## 1. The property that makes a minimal verb set safe

> **`issue` cannot be an oracle, because the caller supplies the secret.**

A caller invoking `issue(plaintext, type, allowedHost)` already holds the plaintext. The broker
returns a deterministic HMAC token derived from it. The caller ends the exchange knowing exactly
what it knew at the start, plus a token that is worthless without the proxy. **No capability is
transferred.**

This is the entire security argument for the verb set, and it is why `resolve` must never appear
on this socket. `resolve(token) → plaintext` *is* an oracle: it converts something the agent has
(a token, freely readable from any file it wrote) into something it does not have. Every verb
proposed for this socket must be run through that test:

> *Does the caller finish this exchange holding something it could not have produced alone?*

`issue`: no. `unlock`: no (it must already know the passphrase). `lock`: no. `resolve`, `list`,
`export`, `getKey`, `rotate`: yes — all rejected.

---

## 2. Verbs — three, and the third is optional

| Verb | Caller | Hot path | Purpose |
|---|---|---|---|
| `issue` | PreToolUse hook, PostToolUse hook, prompt hook | yes | plaintext → `ZNXR_` token |
| `unlock` | `zenux unlock`, from the user's TTY | no | passphrase → key unsealed into broker memory |
| `lock` | `zenux lock`, or on idle timeout | no | zeroize the in-memory key |

`status` is deliberately **absent**. The hook must distinguish `UNLOCKED` / `LOCKED` / `DOWN` to
pick the right deny string, and it already can: `DOWN` is a failed connect, `LOCKED` is a typed
error from `issue`. Adding a status verb would widen the surface to save nothing.

### 2.1 Wire format

Newline-delimited JSON, one request per connection, connection closed by the broker after the
response. No session state, so there is no session to hijack.

```
→ {"v":1,"op":"issue","secret":"…","type":"GitHub Token","allowedHost":null,"ev":{…}}
← {"v":1,"ok":true,"token":"ZNXR_…"}
← {"v":1,"ok":false,"err":"locked"}        // hook renders the LOCKED deny string
← {"v":1,"ok":false,"err":"invalid"}       // schema violation
← {"v":1,"ok":false,"err":"internal"}      // vault unwritable, etc.
```

`v` is present from day one so a version-skew hook and broker fail loudly instead of guessing.
A broker receiving an unknown `v` returns `{"ok":false,"err":"version"}` and the hook denies —
**skew is a deny, never a downgrade.**

---

## 3. Per-operation specification

### 3.1 `issue`

| | |
|---|---|
| **Caller** | any process at the agent's UID |
| **Authentication** | none — and this is deliberate, see §1 |
| **Authorization** | none beyond the schema |
| **Input** | `secret` (string, 1…8192 bytes), `type` (string, must match a known detector name), `allowedHost` (string ≤253 bytes or null), `ev` (bounded evidence object) |
| **Validation** | reject non-UTF8, reject `secret` outside bounds, reject unknown `type`, reject `allowedHost` failing hostname syntax, reject unknown top-level keys |
| **Output** | the token, nothing else. Never the key, never another entry, never a count |
| **Secret exposure** | plaintext exists in broker memory for the duration of the call |
| **Audit** | one `INTERCEPTED` row, written by the broker — not the hook (§6) |
| **Failure** | locked → `err:"locked"`; vault unwritable → `err:"internal"`; both are a **deny** at the hook, per T1-1 |
| **Replay** | harmless and by design: the token is a deterministic HMAC, so a replayed request returns the same token and mutates nothing new |
| **Concurrency** | serialized behind the existing `vault.db.lock`; the broker is the only writer, which removes the cross-runtime lock contention the Go/Node split needs today |
| **TOCTOU** | none introduced: validate and use happen inside one lock hold |
| **Rate limiting** | none. Rate-limiting `issue` would drop credentials on the floor under load — the failure mode is worse than the attack, and there is no capability to protect (§1) |

### 3.2 `unlock` — the one that needs care

| | |
|---|---|
| **Caller** | `zenux unlock`, run by the human |
| **Authentication** | **knowledge of the passphrase, and nothing else** |
| **Authorization** | same |
| **Input** | `passphrase` (1…1024 bytes) |
| **Output** | `{"ok":true}` or `{"ok":false,"err":"passphrase"}` — never a hint, never a distinct code for "wrong" vs "malformed" |
| **Failure** | constant-time comparison of the derived key; identical response shape and timing envelope on every rejection. `lib/keyring.ts` already imports `timingSafeEqual` and uses `scrypt N=2^15, r=8, p=1, keylen=32, maxmem=96 MiB` — verified in source, so this is wiring, not new crypto |
| **Replay** | replaying a correct passphrase re-unlocks an already-unlocked broker: a no-op |
| **Rate limiting** | **required.** Exponential backoff per failed attempt (100 ms doubling to 30 s), reset on success, and every attempt audited as `UNLOCK_FAILED` |

**State the uncomfortable part plainly.** The agent runs at the same UID as the user, so it can
open this socket and call `unlock`. Peercred cannot stop it. What stops it is that it does not
know the passphrase, and that scrypt (N=2^15) makes each guess cost ~100 ms *before* backoff.

That is an honest control, not a boundary. It should be written into
`SECURITY_GUARANTEES.md` as `BEST EFFORT` the day it ships, alongside the existing note that
sealing turns "readable with `cat`" into "readable with a debugger" while `ptrace_scope=0`.

### 3.3 `lock`

Zeroizes the key material and returns `{"ok":true}`. Callable by anyone at the UID — which is
fine: the worst an agent achieves is denying itself the ability to tokenize, and per T1-1 that
means its own credential-bearing calls start getting **denied**. Self-harm, not escalation.

---

## 4. Transport, path, and permissions

Two phases, because the answer changes at #282.

**Phase A — T1-2, same UID.**
`$XDG_RUNTIME_DIR/zenux/broker.sock`, socket mode `0600`, directory `0700`, both owned by the
user. tmpfs, cleared on logout, never on disk. Provides zero protection against the agent — which
is the accurate statement of what T1-2 buys.

**Phase B — #282, separate UID.**
`/run/zenux/broker.sock`. Directory owned `zenux:zenux` `0755`; socket owned `zenux:zenux` mode
**`0660`**, group `zenux-clients`, with the human's UID in that group. This is the crux:
**the agent must be able to connect while the key files must be unreadable to it.** Group-writable
socket, `0600` key files owned by `zenux` — the socket is the only path in, and it exposes exactly
three verbs.

`SO_PEERCRED` earns its place here and only here: reject any connection whose UID is not in the
expected set, which shuts out *other* local users (adversary F). It still does not separate agent
from human, and the design must not pretend otherwise.

**Socket creation must be atomic against pre-planting**: `bind()` to a temp name in the same
directory, `chmod`, then `rename()` into place. A socket the agent created first is a
man-in-the-middle that sees every plaintext — this is the #123 class of bug, one layer out.

---

## 5. Failure behaviour — inherited, not re-decided

Settled by #301/#303 and carried unchanged:

| Condition | Hook behaviour |
|---|---|
| no credential detected | `{}` — **socket never contacted**, today's 3 ms preserved |
| detected, broker `UNLOCKED` | token substituted, call proceeds |
| detected, broker `LOCKED` | `permissionDecision: "deny"`, input returned unmodified |
| detected, broker `DOWN` | `deny` |
| detected, socket timeout (>2 s) | `deny` |
| detected, version skew | `deny` |

**Compatibility break to land deliberately:** `daemon/validate-hook.ts:33` currently asserts the
product *never* blocks. That assertion becomes false. Rewrite it in a commit whose message says
the failure posture changed, and link #301.

---

## 6. Move the audit write into the broker

Currently the Go hook and the Node hooks each append to `audit.jsonl`, which is why #242's
double-wiring produced duplicate rows and needed the dedup fix in `lib/audit.ts` + `main.go`.

Once the broker is the only issuer, it should be the only `INTERCEPTED` writer. That makes the
dedup logic unnecessary rather than merely correct, and collapses two implementations of the
append path into one. **Not required for T1-2 to ship** — but it is the natural moment, and the
alternative is maintaining the Go twin of a workaround for a problem that no longer exists.

It does not fix #212: the log stays same-UID truncatable until the file moves behind the `zenux`
UID at #282, at which point the broker owning the write is a prerequisite anyway.

---

## 7. Migration

1. Broker ships **reading the plaintext `vault.key`**, exactly as the hook does today. Custody is
   unchanged; only the reader moves.
2. Hook gains a socket client behind `ZNXR_BROKER=1`, default **off**. Both paths coexist.
3. Dogfood with the flag on for a full release cycle. `zenux verify` must pass identically with
   the flag on and off — same token for the same canary, since the HMAC is deterministic.
4. Default the flag on. Direct-key path stays reachable via `ZNXR_BROKER=0`.
5. Only after a clean cycle: delete the direct-key path, then T1-3 seals the key.

**T1-2 alone changes no security property.** It is plumbing that makes T1-3 possible. Saying so
in the PR prevents the claim matrix gaining a row it has not earned.

## 8. Rollback

`ZNXR_BROKER=0` restores the direct-key path with no data migration — the vault format is
untouched throughout. The irreversible step is T1-3's `dropLegacyPlaintextKey`, which is a
different PR and gated on a rehearsed migration against a **copy** of a real vault.

---

## 9. Test plan — written before the code

| # | Test | Fails if |
|---|---|---|
| T1 | **verb enumeration** — send every verb outside `{issue, unlock, lock}` | any returns something other than `err:"invalid"` |
| T2 | **oracle resistance** — no request produces plaintext or key material in any response | grep of every response body finds a fixture secret |
| T3 | **fail closed on detection** — broker down, then locked, with a credential present | anything other than `deny` |
| T4 | **untouched path** — no credential present | the socket is contacted at all |
| T5 | **idempotency** — same secret twice | different tokens, or two vault entries |
| T6 | **concurrency** — N parallel `issue` calls, same and distinct secrets | vault corruption, lost writes, or deadlock |
| T7 | **bounds** — 8 KB+1 secret, 254-byte host, unknown type, unknown key, non-UTF8 | anything other than `err:"invalid"` |
| T8 | **version skew** — `v:2` against a `v:1` broker | anything other than `deny` |
| T9 | **unlock backoff** — 10 wrong passphrases | no backoff, distinguishable error text, or timing that separates wrong-vs-malformed |
| T10 | **socket pre-plant** — a socket already at the path, owned by the agent | the broker adopts it instead of failing |
| T11 | **latency** — matched path | > 5 ms at production vault size. Budget comes from the +0.9 ms round-trip spike recorded in `ROADMAP.md` S0-6 — **a prior session's measurement, not re-run here**; re-measure before trusting it as a gate |
| T12 | **parity** — `zenux verify` with `ZNXR_BROKER` on and off | different tokens or different pass counts |
| T13 | *(#282 only)* **peercred** — connect as a different local UID | accepted |

T2 and T10 are the two that would turn a plumbing change into a breach; they are not optional.

## 10. Acceptance criteria

1. All of T1–T12 pass; T13 lands with #282.
2. `zenux verify` prints an identical result with the flag on and off.
3. The unmatched path never opens the socket — asserted by strace or an instrumented counter, not
   by reading the code.
4. `validate-hook.ts` is updated in a commit that states the failure posture changed.
5. No document, page, or PR description claims T1-2 improved key custody.
6. `key-custody.ts` still reports its gaps. **If it goes green at T1-2, something is wrong** —
   the key is still plaintext on disk at this stage.

---

## 11. Residual risk after T1-2

Unchanged and total: the key is still a plaintext file readable by the agent (INV-009). The agent
can also read it *around* the broker, so every verb-level control here is bypassable until T1-3
and #282. The four detection bypasses (#205, #206, #207, and any shape outside the 19 detectors)
are untouched by this work. `unlock` remains callable by the agent, defended only by passphrase
entropy and backoff.

This design is worth building anyway — not because it protects anything, but because nothing that
does can be built until issuance stops holding the key.
