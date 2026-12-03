# What Zenux 0.3.0 claims, and the code that has to be true for each claim

Every customer-facing sentence about protection maps to a surface here. If a claim on the
website, in the README or in the CLI cannot be traced to a row in this file, it is a bug, not a
tweak.

This is written for the person who does not believe us. Each row says what holds, and the
conditions under which it does not.

## The four surfaces

### 1. Prompt — `daemon/znxr-prompt-hook.ts` (UserPromptSubmit)

A credential pasted into the chat is detected, sealed in the vault, and the **message is
refused before the model reads it**. A copy with the token already in place is written to
`~/.zenux/blocked-prompts/` so nothing the user typed is lost.

- **Holds:** the model never receives the credential. Claude Code's UserPromptSubmit contract
  has no `updatedPrompt`, so this is block-and-hand-back, not silent substitution (#194). Do
  not describe it as transparent rewriting; it is not.
- **Does not hold when:** the vault cannot seal the value. The hook then **fails open** — the
  prompt is allowed unchanged and a `HOOK_ERROR` is recorded. That is a deliberate trade
  (blocking with no token to hand back costs the user their message and protects nothing), and
  it means this surface has a failure mode in which the credential does reach the model.
  Contrast with surface 2, which fails closed.

### 2. Tool input — `daemon/znxr-hook.ts` + `daemon/hook-go` (PreToolUse)

A recognized credential in tool input is replaced with a `ZNXR_` token **before the tool runs**,
so what lands on disk, in a command argument or in a request body is the token.

- **Holds:** this is the strongest surface and the one the demo shows. Tool selection is
  deny-by-default (`PRE_MATCHER = '*'`, #94), with a small read-only exemption list
  (`Read`, `Glob`, `Grep`, `TodoWrite`, `NotebookRead`) whose arguments are paths and patterns.
- **Fails closed:** if the vault cannot seal the value, the call is **denied** rather than run
  with plaintext (#312).
- **Does not hold when:** the credential shape is not one of the 19 detectors
  (`daemon/lib/patterns.ts`), or the call does not pass through the local hook at all — a
  hosted, remote or otherwise specialized execution path.

### 3. Tool output — `daemon/znxr-post-hook.ts` (PostToolUse)

A recognized credential a tool **prints back** is detected, vaulted, and replaced in the
model-facing result, preserving the response shape.

- **Holds:** the model does not read the credential in that result.
- **Does not hold for anything that already happened.** This runs *after* execution. It cannot
  undo the tool's side effects and it cannot erase upstream telemetry that already captured the
  original result. This is the surface that makes an unqualified "never" false.

### 4. Egress — `daemon/znxr-proxy.ts`, `daemon/lib/egress-scan.ts`, `daemon/lib/egress-route.ts`

**Zenux mediates supported HTTP(S) egress from agent Bash commands.** Two things happen there,
and they are separate mechanisms with separate guarantees:

**(a) A token resolves only at the host it is bound to**, and stays inert everywhere else.

**(b) A recognized credential travelling in PLAINTEXT is refused** rather than forwarded — in
the request line, in any header name or value, or in the body — unless it is addressed to its
own provider host over TLS. This covers the credential that comes into existence *during*
execution (`curl -d "$(cat .env)" https://…`), which the pre-tool hook cannot see.

Measured end to end on 2026-09-05, 20 attack shapes, real hook binary and real proxy, synthetic
credentials minted at execution time (`daemon/test/egress-routing-matrix.ts`):

| | routed to the boundary | credential reached the destination |
|---|---|---|
| before #380 | 0/20 | 20/20 |
| now | 20/20 | **0/20** |

**Routing is not the boundary.** `lib/egress-route.ts` only decides whether a command receives
the proxy environment; `lib/egress-scan.ts` decides what may leave. A routing miss therefore
degrades to "unmediated, as before", never to a false pass.

- **Holds for** `curl`, `wget`, `python3` (urllib and requests), Node `http.request`, and Node
  native `fetch` — each measured to block a credential *and* still carry ordinary traffic
  (`daemon/test/proxy-client-compat.ts`, 13/13).
- **Does NOT hold when the command removes the routing.** Routing is applied as environment
  variables on the command itself. A command that unsets them, or a client flag that opts out
  (for example `curl --noproxy` or `--proxy ''`), is not mediated.
  Measured 2026-09-13 against the real hook binary and the real proxy, synthetic credentials
  minted at execution time: `unset HTTP_PROXY HTTPS_PROXY …; curl`, `env -i PATH="$PATH" curl`,
  `curl --noproxy '*'` and `curl --proxy ''` each delivered a recognized credential to its
  destination, while the same command without the edit was refused. This is a property of the
  mechanism, not a defect in it: an in-band prefix cannot defend against the shell it runs in.
  An out-of-band boundary is 0.4.x work and is deliberately not back-ported here.
- **Requires the Zenux CA file.** Without it the hook injects no routing at all and egress is
  unmediated. `zenux status` reports DEGRADED and says so.
- **Can be switched off.** `ZNXR_AUTO_EGRESS=0` disables routing; `zenux verify` warns and names
  what is still covered.
- **Does NOT hold for non-HTTP egress.** `scp`, `rsync`, raw sockets, DNS exfiltration and
  arbitrary custom protocols do not pass through an HTTP proxy and are not mediated. Zenux does
  not claim to protect them, and no test here implies otherwise.
- **Does NOT hold for a client that ignores proxy environment variables.** The ones measured
  here honour it; an arbitrary client need not.
- **Zenux replaces an existing upstream proxy** rather than chaining to it. A machine that must
  egress through a corporate proxy is an unsupported configuration. Your `NO_PROXY` entries ARE
  preserved and merged.
- **A credential split across two separate tool calls** is never whole in any single payload and
  is not detected. This is an event-boundary limitation, not a network one.

## Conditions that apply to every surface

- **Hooks load at session start.** A Claude Code or Codex session that was already running when
  Zenux was installed is not protected until it is restarted.
- **Detection is a list, not a guarantee.** 0.3.0 recognizes 19 credential shapes. A secret
  whose shape is not in that list passes through every surface untouched.
- **The vault key sits beside the ciphertext** (INV-009). Zenux protects a credential from the
  agent, not from a human with your filesystem.
- **This is detection and mediation at the agent boundary, not prevention against a determined
  local attacker.** A process running as you can edit `SHA256SUMS`, remove the hook binary, or
  read `vault.key`. `lib/gate-integrity.ts` says the same thing in its own header.

## Three limits that apply everywhere

These hold for every claim in this file and are stated on every public surface.

- **Tokens resolve only at their own host.** Provider keys belong to their provider's API, and a
  secret found next to a URL or a connection string belongs to that host. A token with no known
  host is never restored at any host.
- **Claude Code's transcript keeps the original.** Claude Code writes each tool call to its local
  transcript (`~/.claude/projects/…`) before PreToolUse runs, so that file still holds the real
  value even though the tool received the token.
- **No network calls by default.** Nothing is sent anywhere unless you run
  `zenux version --check` or configure cloud sync (`ZENUX_CLOUD_URL`, `ZENUX_CLOUD_DEVICE`,
  `ZENUX_CLOUD_TOKEN`), which sends an event record with no credential in it.

## The headline

> "Secrets never reach the agent."

**"never" is a universal guarantee, and the product makes a conditional one.** It is true for a
*recognized* credential on a *covered* path with a *restarted* session — which is the common
case, and is genuinely strong — and it is not true for an unrecognized shape, an uncovered
execution path, or the prompt hook's fail-open branch.

Nothing on the page contradicts the surfaces above, and the Platform section states the
PostToolUse ordering limitation plainly. But the headline is the one line that is read without
the qualifications underneath it. Three alternatives that keep the force and drop the universal:

1. **"Recognized credentials never reach the model."**
   Keeps "never", and earns it by naming the two real scopes: what is recognized (the 19
   detectors, which the coverage section already lists) and who is being protected from (the
   model, which is more precise than "the agent"). Invites the question "recognized by what?",
   which the page answers one scroll down.

2. **"Your agent works with tokens, not secrets."**
   States the observable outcome rather than a negative universal, and it is exactly what the
   demo proves: `cat .env` shows `ANTHROPIC_API_KEY=ZNXR_…`. Nothing here can be falsified by
   an edge case, because it describes what the customer will see on their own machine.

3. **"The credential is swapped before the tool runs."**
   The mechanism and the timing, stated as fact. This is PreToolUse's literal contract, it is
   the strongest surface, and it is the sentence a skeptical engineer can check in ten seconds
   with `zenux verify`. Narrower than the others by design.

Recommendation: **(1)**. It is the smallest change from the current line, it keeps the
absolutism that makes the headline land, and every word of it is defensible. (2) is the safest
and the best fit for a sub-headline under it. (3) is the better line for the demo section
specifically, where the mechanism is what the viewer is about to watch.
