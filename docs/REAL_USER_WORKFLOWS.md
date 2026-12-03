# Real user workflows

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

Zenux is only protective if people leave it on. This file is about the ways it gets turned off.

Every row is judged by one question: **would a working developer tolerate this on day 30?**
Not day 1 — day 1 tolerance is high and day 30 tolerance is what decides whether the product is
installed a year from now.

Verified 2026-08-15 against the live install.

---

## The uninstall triggers, ranked

These are the realistic causes of removal, in order.

### U-1 `HIGH` — a tokenized `.env` breaks the user's own app
The agent edits `.env`; the hook swaps the real key for `ZNXR_…`. Then `npm run dev`, a systemd
unit, or a Docker build reads that file directly. None of them go through the proxy, so they get
an inert string and a 401 with no explanation.

**This is the single most likely reason someone uninstalls**, because the failure appears in the
user's own application, minutes or hours later, with nothing pointing at Zenux.

*Handled, and handled well (#196).* The PostToolUse hook says so at the moment it happens — the
agent is right there — and `zenux restore --list` names every file holding tokens. The claim is
audited: `wasTokenizedByZenux()` requires both a token match **and** audit-backed authorship, so
the warning does not fire on files Zenux did not write (#261).

*Residual:* the user has to still be in the session to see the message. A tokenization on Friday
that breaks a deploy on Monday has no such surface.

### U-2 `RESOLVED` — Node-native HTTP and `fetch` are mediated (#288, #134, #380)
Previously a Node SDK call left with an unresolved token and failed to authenticate: safe, since
the credential did not leak, but broken — and the breakage looked like a Zenux bug rather than a
documented limit.

Both causes are fixed:
- **The Go/TS drift.** `NODE_USE_ENV_PROXY=1` was set only in the TypeScript hook, while a CLI
  install runs the **Go** binary. It is now set in both runtimes and asserted per-runtime by
  `daemon/test/proxy-env-precedence.ts`.
- **The CONNECT assumption.** undici tunnels even an `http://` target and then speaks cleartext
  inside the tunnel; the proxy used to TLS-handshake every tunnel, so those requests died with
  "Response does not match the HTTP/1.1 protocol" and never reached the boundary.

Measured (`daemon/test/proxy-client-compat.ts`, 13/13): Node `http.request` and native `fetch`
each withhold a credential from an unapproved destination and still carry ordinary traffic.

*Residual:* a client that ignores proxy configuration entirely, and any non-HTTP protocol, are
still outside the mediated path — stated as their own limits rather than as a Node problem.
### U-3 `MEDIUM→HIGH after #283` — the passphrase prompt
Not yet shipped. Once the key is sealed, the daemon needs unlocking after every reboot, and with
fail-closed-on-detection (#283) any tool call carrying a credential is **denied** until it is.

This is the biggest adoption risk in the current plan. It must be designed before the broker is
built, and the deny message is the entire UX: what happened, that nothing was written, the exact
command out, and that the call can simply be retried. A deny reading "broker unavailable" gets
interpreted as a bug and answered with an uninstall.

### U-4 `MEDIUM` — a false positive on something that is not a credential
A high-entropy string tokenized inside a config or a test fixture, breaking something for no
security benefit. `false-positives.ts` guards this and detectors carry per-detector
`validate()` rejections for doc placeholders (#146) — scoped per detector on purpose, because a
blanket "reject repeated-character bodies" rule broke legitimate test fixtures.

### U-5 `LOW` — the hook adds latency to every tool call
3 ms today, measured. Was 2.1 s at one point (#204, fixed) — that version would have been
uninstalled within a day. `hook-latency.ts` is now a permanent gate, which is the right response
to having shipped it once.

---

## Environment coverage

| Environment | Status | Notes |
|---|---|---|
| Interactive Claude Code, Linux | **Works** | The tested path. Autostart via `systemd --user` — verified: `zenux-daemon.service` is `enabled` on this machine |
| Interactive Claude Code, macOS | **Unverified** | Same code path, and the `darwin` hook binaries ship in the bundle — but no step of the release exercise has run on macOS, and the autostart evidence above is `systemd`, which macOS does not have (it uses `launchd`). Unproven, not known-broken |
| `claude -p` (non-interactive) | **No protection** | Runs **no** PreToolUse hooks (#193). Anything "verified" through `claude -p` is an artifact of the fixture. Never validate this way |
| CI / GitHub Actions | **Unhandled** | No TTY, so `restore` and `rotate` are unreachable by design; after #283 there is also no way to unlock. Needs an explicit story or an explicit "not supported" |
| Docker / devcontainer | **Unhandled** | An agent inside a container has no hook unless Zenux is installed inside it. The host install protects nothing in there |
| WSL | **Untested** | Frequently no keychain, `ptrace_scope=0`. Relevant to #282 |
| Windows | **Broken** | `install.ps1` fetches a private repo archive (404) and wires an architecture that no longer exists (#263). Vault key left with default ACLs (#182) |
| Multiple concurrent sessions | **Works** | Cross-process `O_EXCL` lock file, shared by Go and Node (#116). `vault-concurrency-cross.ts` covers it |
| Reboot | **Works** | systemd user unit; connector falls back to a detached spawn if the unit reports success without a listener |
| Corporate proxy / VPN | **Untested** | Zenux sets `HTTP_PROXY` itself, so an existing corporate proxy setting is overwritten for tokenized Bash commands. Nobody has tested chaining |

---

## Frictions that are correct and should not be "fixed"

Listed because each will eventually be reported as a bug.

- **Hooks load at session start.** Editing `settings.local.json` mid-session does nothing until
  restart. Confusing, and the alternative (re-reading config per call) is a live attack surface.
- **`restore` and `rotate` require a TTY.** That is precisely what stops an agent invoking them.
  The friction *is* the control (T-13, #211).
- **`Grep`/`Read`/`Glob` are exempt.** Rewriting a search pattern would break the search while
  hiding nothing. The negative control for the whole system is that a `Grep` for a
  credential-shaped pattern comes back untouched.
- **A refused message on paste.** `UserPromptSubmit` cannot rewrite a prompt, only refuse it
  (#194) — so a pasted credential costs an interruption. The block is made recoverable: the
  message is written back with tokens already substituted, and the refusal names the file.

---

## What is missing

1. **A CI story.** Today Zenux is implicitly laptop-only. Say so, or build for it — but do not
   let a user discover it when their pipeline breaks.
2. **A Docker story.** Same. Agents increasingly run in containers.
3. **An "is it on?" habit.** `zenux verify` is presented as an install step, not an operational
   one. See `WEBSITE_AUDIT.md` W-1.
4. **A recovery path for U-1 outside a live session.** `zenux restore --list` exists; nothing
   surfaces it to someone debugging a Monday-morning deploy failure who has never heard of it.

---

## The rule

When a control breaks a normal workflow, the fix is a **more precise boundary**, not a weaker
one. `NO_PROXY=localhost` is the model: local development keeps working, and the cost — a
localhost relay is an unblocked exfiltration path — is written down in `THREAT_MODEL.md` T-4
rather than quietly accepted.
