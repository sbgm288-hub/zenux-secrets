# 114c — Unlock UX design

**Status:** `ROADMAP.md` T1-1 — **complete**. This is the design; none of it is built yet.
It was the blocker on #283 (T1-2) and #282 (T1-4); **both are now unblocked.**
Written and decided 2026-08-15 against `main` @ `dc52348`.

> **DECIDED 2026-08-15 — fail closed on detection.** Guy's call, taken against the alternatives
> below. A tool call carrying a detected credential is **denied** while the broker is locked or
> down. Every other call proceeds untouched, and the unmatched path never contacts the broker at
> all.
>
> The reasoning: fail-open lapses at exactly the moment the user believes they are covered — a
> reboot, a crash, the first call of the day. That is #266's failure class one layer down, and
> #266 is the most serious defect this product has found in itself.
>
> Two alternatives were considered and rejected. **Fail open loudly** keeps the agent running but
> leaves a window after every reboot where nothing is protected, distinguishable from normal
> operation only by a warning the user may scroll past. **Fail closed only when sealed** (deny on
> `LOCKED`, warn on `DOWN`) is tempting because a locked vault is a deliberate user state while a
> down broker is a fault — but that inverts the risk: a crashed broker is precisely the case where
> the user has no reason to suspect anything changed.
>
> This decision is what makes §6 a deny string rather than a warning, and it is why
> `daemon/validate-hook.ts:33` (§8) must be rewritten rather than worked around.

---

## 1. The question every option is measured against

From `ROADMAP.md` T1-1:

> **Is there a step the agent, running as this UID, cannot perform?**

If the answer is no, the scheme is obfuscation. The agent is the adversary in this threat
model; it runs as the user; it can read any file the user can read, inspect the user's
environment, and call any command the user can call.

### 1.1 The options, run through it

| Unlock mechanism | Step the agent cannot perform? | Verdict |
|---|---|---|
| Passphrase in an env var | none — agent reads its own env, and `/proc/<pid>/environ` for the daemon | **fails** |
| Passphrase in a config file | none — same UID, same read permission | **fails** |
| Passphrase in the OS keychain, auto-unlocked at login | none — the agent invokes `secret-tool` / `security find-generic-password` exactly as the user would | **fails** |
| Passphrase in a CI secret / `ZENUX_PASSPHRASE` | none — it is in the environment of the process the agent controls | **fails** |
| Passphrase derived from machine identity (hostname, machine-id) | none — readable | **fails** |
| **Human types it into a process the agent does not control** | **yes — the agent cannot produce the passphrase** | **holds** |
| Hardware token / TPM with presence check | yes | holds, out of scope for now |

Only the last two survive, and they survive for the same reason: **the secret enters the system
through a channel the agent has no handle on.** Everything above them moves the key somewhere
else and calls it custody.

This table exists so the failing options are named. They are the ones that will be proposed —
they are all much easier to build, and each one is defensible in isolation right up until this
question is asked.

---

## 2. The constraint — measured, and narrower than previously written

The prior record (session 23, on #114) says: *a PreToolUse hook can never prompt — stdin is the
payload and is consumed, nothing is a TTY, `/dev/tty` is ENXIO.*

**Re-measured 2026-08-15. The ENXIO result reproduces, but the reason is not "there is no
terminal anywhere", and the distinction matters.**

```
tool process    pid 530720  ppid 5910  sid 530720  tty ?        ← its own session, no ctty
claude          pid 5910    ppid 5416  sid 5416    tty pts/0    ← HAS a controlling terminal
zsh             pid 5416    ppid 5365  sid 5416    tty pts/0
```

```json
{ "devtty": "FAILED ENXIO", "stdinIsTTY": false, "stdoutIsTTY": false,
  "stderrIsTTY": false, "stdinRead": "87 bytes consumed from stdin" }
```

Claude Code holds `pts/0`. It puts each **tool** process in a *new session* (`sid == pid`), which
detaches it from the controlling terminal — that is what produces ENXIO, not the absence of a
terminal.

### 2.1 What is therefore NOT established

**This was measured in a tool process, not in a hook process.** If hooks are spawned without the
same `setsid`, they would inherit `pts/0` and `/dev/tty` would open. The two are spawned by the
same parent but nothing here proves they are spawned the same way.

To measure it directly: add a PostToolUse hook that writes the §2 probe's JSON to a file,
restart Claude Code (hooks load at session start), trigger one tool call, read the file. It
needs a restart, so it has not been done in this session.

### 2.2 Why the design does not depend on the answer

**Even if a hook can open `/dev/tty`, it must not prompt.** Three independent reasons, none of
which is about the terminal:

1. **Concurrency.** Tool calls run in parallel and hooks are per-call. Two calls carrying
   credentials would race for the same terminal and interleave their prompts.
2. **The 60-second budget.** A hook that blocks on human input inside the tool-call path either
   times out or stalls the agent, and a hook timeout is a fail-open path (#266).
3. **Wrong actor.** The prompt would appear mid-agent-turn, attributed to the tool call rather
   than to Zenux, in a UI the user is not reading as a security prompt. A credential passphrase
   typed in response to something the agent caused is a phishing shape.

**So unlock happens out-of-band, in a command the user runs deliberately.** That conclusion is
reached from concurrency, budget and phishing — three things measured or structural — and does
not rest on the ENXIO result. §2.1 is recorded so nobody re-derives the design from a claim that
is only partly verified.

---

## 3. The shape

```
  user                          zenux unlock (separate process, user's own terminal)
    │                                    │ reads passphrase, no echo
    │                                    ▼
    │                        broker  ── unseals vault.key.enc into memory ──┐
    │                                                                       │
  agent ── tool call ── PreToolUse hook ── detects a credential? ──no──▶ {} │ (never touches
                                             │                              │  the socket)
                                            yes                             │
                                             ▼                              │
                                    unix socket: issue ────────────────────▶┘
                                             │
                        ┌────────────────────┼────────────────────┐
                        ▼                    ▼                    ▼
                    UNLOCKED              LOCKED               DOWN
                    ZNXR_ token           deny (§6)            deny (§6)
```

Two properties carried from #283 that shape everything else:

- **Detection stays in the hook.** It is pure regex and needs no key, so the socket is touched
  only when a credential is actually present. The overwhelming majority of tool calls never
  contact the broker and keep today's 3 ms.
- **The verb set is `issue` only.** No `resolve`, no `list`, no `export`. Enumerated by a test,
  not asserted in a comment.

---

## 4. Four states, and they must be distinguishable from day one

#283's acceptance criteria require broker-down and broker-locked to be distinct in the audit and
in `zenux verify`, and for neither to be confusable with "no secret found".

| State | When | Hook behaviour on a detected credential | Audit event |
|---|---|---|---|
| `UNLOCKED` | normal | issue token, rewrite input | `INTERCEPTED` |
| `LOCKED` | key sealed, not yet unlocked since boot | **deny** (§6) | `POLICY_DENIED` + `reason: locked` |
| `DOWN` | broker not running / socket missing / refused | **deny** (§6) | `POLICY_DENIED` + `reason: broker_unreachable` |
| `NO_MATCH` | no credential detected | `{}` — socket never contacted | none |

**`LOCKED` is not reachable until T1-3.** At T1-2 the key is still plaintext on disk, so the
broker needs no passphrase and only `DOWN` can occur. The distinction must nevertheless be built
in T1-2, because T1-3 adds the state and will otherwise inherit whatever collapsed message T1-2
shipped. Whoever builds T1-2: **do not write a single "broker unavailable" path.**

`NO_MATCH` and `DOWN` producing different observable behaviour is the property that #266 was
about. A denied call and a clean call must never look the same.

---

## 5. The commands

```
zenux unlock      prompt for the passphrase (no echo), unseal into broker memory, confirm state
zenux lock        drop the key from broker memory; the next detected credential denies
zenux status      already exists — gains an explicit protection state, not `daemon: true`
```

`zenux unlock` reads from **its own** terminal. It is a normal foreground CLI command the user
runs; it has a TTY because the user launched it. It is not in the agent's path and the agent
never sees the passphrase.

If `zenux unlock` is invoked without a TTY it must **fail with a message**, never fall back to
reading a passphrase from an env var or argv — argv is world-readable on Linux, and an env
fallback re-introduces row 1 of §1.1 through the back door.

---

## 6. The deny message — the literal bytes

U-3 in `REAL_USER_WORKFLOWS.md`: *the deny message is the entire UX. A deny reading "broker
unavailable" gets interpreted as a bug and answered with an uninstall.*

Four things it must carry: **what happened, that nothing was lost, the exact way out, and that
retrying works.**

### `LOCKED`

```
Zenux blocked this tool call: it contains a credential, and the vault is locked.

Nothing was written, sent, or changed. Your credential is untouched and still in
the file it came from.

Unlock it in any terminal, then run this tool call again:

    zenux unlock

Zenux stays locked after a reboot until you unlock it once. Calls that do not
carry a credential are not affected and keep running normally.
```

### `DOWN`

```
Zenux blocked this tool call: it contains a credential, and the Zenux broker is
not reachable, so the credential cannot be protected.

Nothing was written, sent, or changed. Your credential is untouched.

Check and start it, then run this tool call again:

    zenux status
    zenux start

Zenux denies only the calls that carry a credential. If you would rather this
call went out unprotected, that is a deliberate choice:

    zenux unprotect --once
```

Notes on the wording, each of which is a decision:

- **"Nothing was written, sent, or changed"** goes second, before the instruction. The user's
  first question on a block is whether something broke or leaked.
- **"still in the file it came from"** pre-empts the #266 fear directly: that the tool destroyed
  the credential. It did not — deny returns the input unmodified.
- **"Calls that do not carry a credential … keep running normally"** stops the user concluding
  the agent is bricked, which is what drives an uninstall.
- **The command is on its own line, indented, copy-pasteable.** No prose wrapped around it.
- **No "error", no "failed", no stack trace, no issue number.** This is not a crash; it is the
  product doing its job.
- **`zenux unprotect --once`** exists so the user has a deliberate escape that is *logged*,
  rather than reaching for uninstall. It must write an audit row. Naming an escape hatch is what
  keeps a fail-closed product installed. **This command does not exist yet** — it is part of
  T1-2's scope, not a separate idea.

---

## 7. Headless, CI, and background agents

The section a reader checks first, because it decides whether Stage 1 is adoptable.

There is no honest way to have both "a human types a passphrase" and "unattended machines are
fully protected". Pretending otherwise is how §1.1's failing options get adopted.

| Context | Answer |
|---|---|
| Interactive dev laptop | `zenux unlock` once per boot. The target case. Full guarantee. |
| `systemd --user` autostart after reboot | Broker starts **locked**. First detected credential denies with the `LOCKED` message. This is intended, and is why that message must be excellent. |
| CI / GitHub Actions | **Explicitly degraded mode.** Credentials in CI are already in the CI secret store, which the job can read by design — Zenux cannot improve on that, and must not claim to. |
| Container / cloud agent | Same as CI. |
| `claude -p` (non-interactive) | Runs no PreToolUse hooks at all (#193). Unaffected by this design, and already outside the guarantee. |

**Degraded mode must be labelled, not silent.** `zenux status` and the dashboard say
*"running unsealed — the vault key is readable by this UID"*, and `SECURITY_GUARANTEES.md`
records that the sealed-key guarantee does not apply. A degraded mode that looks identical to a
protected one is the same defect as #266 and as the dashboard empty state (#164).

The unattended answer is **T1-4 (#282), not a passphrase**: a separate UID gives an unattended
machine a real boundary without a human in the loop. That is the reason #282 exists and the
reason T1-3 alone is not the destination.

---

## 8. What this changes elsewhere — in scope, not follow-up

- **`daemon/validate-hook.ts:33` currently asserts the product never blocks.** Verified
  2026-08-15, the assertion is literally:

  ```ts
  ok(out?.hookSpecificOutput?.permissionDecision === 'allow', 'allows the call (never blocks)')
  ```

  Fail-closed-on-detection makes it false. It must be **rewritten deliberately, in a commit whose
  message says the failure posture changed** — otherwise the first person to hit it reads a red
  suite as a regression and "fixes" it by restoring fail-open. Named here so it cannot be
  discovered by accident. (It runs as `legacy:validate-hook` in the suite; note the path is
  `daemon/validate-hook.ts`, not `daemon/test/`.)
- **`zenux verify`** gains checks for locked-denies and down-denies. Its count is built as
  `${pass}/${pass+fail}` and must stay that way (#260).
- **`SECURITY_GUARANTEES.md`** gains the degraded-mode entry from §7 in the same PR as the code,
  not after it.
- **`REAL_USER_WORKFLOWS.md` U-3** gets updated from "not yet shipped" with the §6 strings.

---

## 9. What sealing does not buy — write this down before it ships, not after

`ROADMAP.md` T1-3: *`ptrace_scope=0` means a same-UID process can still lift the key from daemon
memory. This step alone is `BEST EFFORT`, never a guarantee.*

Measured on this machine, 2026-08-15: `/proc/sys/kernel/yama/ptrace_scope` is **`0`**, so a
process at the agent's UID can attach to the broker and read the unsealed key straight out of
its memory. No exploit required — this is `ptrace` working as configured.

**Therefore T1-3 changes the vault key from "readable with `cat`" to "readable with a debugger",
and nothing more.** That is a genuine and worthwhile increase in cost. It is not custody.

The guarantee arrives at **T1-4 (#282)** and only there, because a separate UID is what makes
`ptrace` fail. `key-custody.ts` is written to keep reporting its two gaps until then, and its
`note()` is promoted to `ok()` only when the UID boundary lands — deliberately, so that shipping
T1-3 cannot make the suite look like custody was solved.

Anyone writing copy the day T1-3 ships: it is `BEST EFFORT`. `SECURITY_GUARANTEES.md` is the
ceiling.

---

## 10. Definition of done for T1-1

- [x] The discriminating test applied to every candidate, with the failing ones named (§1.1)
- [x] The prompt constraint re-measured, and the part that is *not* established stated (§2)
- [x] Four states defined, with `LOCKED` required to be distinguishable before it can occur (§4)
- [x] The literal deny strings written (§6)
- [x] Headless/CI answered explicitly rather than deferred (§7)
- [x] Collateral changes named, including the test that must be deliberately rewritten (§8)
- [x] The limit of T1-3 recorded before it ships (§9)
- [x] **Fail-closed vs fail-open decided** — fail closed on detection, 2026-08-15

**T1-1 is complete. #283 (T1-2) is unblocked.**
