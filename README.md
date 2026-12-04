# Zenux — Secrets

**Your AI agent works with a token. Your API key stays on your machine.**

Zenux is a free, open-source (MIT) security gate for Claude Code and Codex. Before a tool
runs, it swaps recognized API keys for `ZNXR_` tokens and keeps the real values in an
encrypted vault on your machine. A local proxy swaps a token back only for requests to the
host that key belongs to. Everywhere else, the token is worthless.

```bash
curl -fsSL https://zenux-secrets.vercel.app/install.sh | bash   # Linux tested · macOS not yet verified
zenux verify                                                    # checks every step on your own machine
```
```powershell
irm https://zenux-secrets.vercel.app/install.ps1 | iex          # Windows (preview)
node "$HOME\.zenux\bin\znxr-verify.js"                          # the Windows equivalent of zenux verify
```

| What the agent does | What happens |
| --- | --- |
| Writes `ANTHROPIC_API_KEY=sk-ant-…` into a file or a command | The tool receives `ZNXR_…` instead |
| Calls `api.anthropic.com` with that token | The proxy restores the real key and the request works |
| Sends the same token anywhere else | Refused, and logged as `REFUSED_HOST_MISMATCH` |

Runs locally, sends nothing by default. Read the limits before you rely on it:
[`docs/CLAIMS.md`](docs/CLAIMS.md). Prefer a plugin? See *Install as a Claude Code plugin* below.

---

An AI security gate for Claude Code that intercepts recognized credentials on supported
hook paths before the tool executes. Real secrets are swapped for `ZNXR_` tokens, kept in a
local AES-256-GCM vault, and resolved back to the real value only on tested proxy paths — and
only at the host that token is bound to. If Zenux cannot tell where a credential belongs (say, a
GitHub token sitting in a file), the token is not bound to any host and the proxy refuses it (#452, #95).

Secrets the agent **writes or sends** — file contents, command arguments, request
bodies — are swapped for tokens *before* the tool runs, so the rewritten action uses the
token rather than the plaintext. On supported PostToolUse paths, recognized secrets a tool
**emits** are vaulted and replaced with tokens in the model-facing output while the
native output shape is preserved. The tool has already run at that point: side effects
and upstream telemetry can still contain the original output, and unhooked/unsupported
paths are not protected by this post-execution replacement. The vault and the proxy
never leave the machine.

> **One repo, by design.** Dashboard, installer, and daemon live together so a
> release is a single consistent unit. Before this consolidation the installer
> downloaded a *different* repo that didn't contain the daemon, so every install
> silently failed. That class of bug is now structurally impossible.

## Layout

```
zenux-secrets/
├── apps/
│   ├── dashboard/   Vite + React live monitor (deploys to zenux-dashboard.vercel.app)
│   └── installer/   install/start/stop/uninstall scripts + landing (zenux-secrets.vercel.app)
├── daemon/          the local interceptor: hooks + proxy + vault (znxr-*.ts)
└── docs/            architecture & data contract
```

## How it works

0. **Prompt refused** — a credential pasted straight into the chat never becomes a tool call,
   so no PreToolUse hook can see it. `UserPromptSubmit` (`daemon/znxr-prompt-hook.ts`) vaults it
   and **blocks the message** — Claude Code's API has no prompt rewrite, only a refusal. Your text
   is written back out with the token already swapped in, at a path named in the refusal (#194).
1. **Hook intercepts** — configured tool calls invoke Zenux. Recognized secrets in supported
   input fields are swapped for `ZNXR_` tokens before the tool executes (`daemon/znxr-hook.ts`,
   PreToolUse). On supported PostToolUse paths, recognized secrets in model-facing tool
   *output* are replaced too (`znxr-post-hook.ts`) while preserving the response shape.
2. **Token issued** — the real value is AES-256-GCM encrypted in the local vault
   (`~/.zenux/vault.db`). The same secret always maps to the same token.
3. **Proxy resolves** — at egress the local MITM proxy (`znxr-proxy.ts`, `:14322`)
   replaces tokens with real credentials, but only to their bound provider host. A
   token sent anywhere else goes out unresolved, and the proxy logs a `REFUSED_HOST_MISMATCH`
   event. A token issued with no known destination is refused and is not bound.
4. **Agent stays blind to supported rewritten paths** — secrets in tool *input* are
   tokenized before the tool runs. Recognized secrets a supported tool *emits* are
   replaced before the next model step. This cannot undo the completed tool's side
   effects or redact telemetry captured before PostToolUse, and it does not cover tools
   that bypass the local hook path.

**Both halves are automatic.** Hiding works the moment you install. Resolving at egress
also works out of the box for the agent's shell commands: when the hook tokenizes a
secret in a `curl`/`python`/`git`/`wget` call, it routes that command through the local
proxy with env-scoped CA trust (no sudo, no wrapper), so the token resolves at its bound
host. Disable that auto-routing with `ZNXR_AUTO_EGRESS=0`. The only thing that still
needs the optional system-wide CA (`--install-ca`, sudo) is transparent coverage of clients
that ignore proxy env entirely, or processes you launch outside the hook. Node's own HTTP and
`fetch` are no longer in that category — the auto-egress prefix sets `NODE_USE_ENV_PROXY=1` in
both the Go and TypeScript hooks. See *Enable egress resolution*.

The daemon serves its local dashboard + API + WebSocket on `http://127.0.0.1:14323`. The
hosted Vercel dashboard is a separate, authenticated, real-data-only surface. When explicitly
configured, the daemon sends a strict pseudonymized event projection over outbound HTTPS; it
never substitutes sample activity.

## Install (end users)

```powershell
# Windows (PowerShell)
irm https://zenux-secrets.vercel.app/install.ps1 | iex
```
```bash
# macOS / Linux
curl -fsSL https://zenux-secrets.vercel.app/install.sh | bash
```

Then open **http://127.0.0.1:14323**. The `Connect` page detects your OS and shows
the right command per surface (Claude Code CLI and Claude Desktop).

## Install as a Claude Code plugin

The installer above wires hooks into `~/.claude/settings.json`, which Claude Code applies
to every project. The plugin is the
other path: the hooks travel with the plugin, so they follow you to any project without
touching your settings file.

```bash
/plugin marketplace add sbgm288-hub/zenux-secrets
/plugin install zenux-secrets@zenux-secrets
```

Hooks are read at **session start**, so restart Claude Code before the plugin does
anything. Confirm it took with `/hooks` — you should see two `${CLAUDE_PLUGIN_ROOT}`
commands registered under PreToolUse and PostToolUse, both with matcher `*`.

**What the plugin gives you on its own:** tokenization of secrets in tool input before
the tool runs, detection of secrets in tool output, the AES-256-GCM vault, and the audit
log at `~/.zenux/audit.jsonl`. That is the enforcement path, and it needs nothing else.

**What it does not give you:** egress resolution and the dashboard. Both need the daemon.
Without it there is no `~/.zenux/ca/ca.crt`, so the hook's auto-egress prefix is skipped
(`proxyEnvPrefix()` returns `""` — fail safe, never a crash) and a tokenized `curl` reaches
the real API carrying an inert `ZNXR_` token, which the provider answers with a 401. That
is the expected behaviour, not a bug: the secret was withheld. Run the installer above
alongside the plugin if you want tokens to resolve at their bound host and a live monitor
at http://127.0.0.1:14323.

**Don't run both wirings at once for long.** If `~/.claude/settings.json` still has
Zenux hooks and the plugin is enabled, both fire on every tool call. Nothing corrupts —
tokens are deterministic, `ZNXR_`-prefixed values are never re-tokenized (#121/#137), and
the egress prefix is guarded by a marker — but you get two `INTERCEPTED` rows per secret
in the audit and the dashboard. The installer removes Zenux entries from
`~/.claude/settings.local.json` on connect, because that file only applies when the
project root is your home directory. Verify the plugin fires, then remove the
`PreToolUse` and `PostToolUse` entries from `settings.json`.

## Updating

There's no auto-update yet (#168) — re-run the install command for your OS above.
It's safe to re-run: it re-downloads the latest bundle, rewires the hooks (existing
non-Zenux hooks are preserved), and restarts the daemon so the new build actually
takes effect (systemd/launchd `restart` where available, otherwise the connector
stops the old detached process before starting the new one).

To check what's actually running on a machine — e.g. before assuming a fix from a
newer release is in effect — run `zenux version` (or `zenux status` / open
**http://127.0.0.1:14323**, whose `/api/status` response includes a `version` field).

## Enable egress resolution

For the agent's own shell commands this is **already on** after install: a tokenized
`curl`/`python`/`git`/`wget` call is auto-routed through the proxy with env-scoped CA
trust, so it resolves at the bound host with no sudo and no wrapper. (Turn it off with
`ZNXR_AUTO_EGRESS=0`.)

The system-wide CA trust below is **optional** — it's only for transparent coverage of
processes that ignore proxy configuration entirely, or that you launch outside the hook:

```bash
# Trust the local CA. This modifies the system trust store, so it never elevates on its
# own — it prints the exact privileged command for you to review and run.
node ~/.zenux/bin/znxr-launch.js --install-ca

# Then run anything under the proxy (whole session, non-hooked tools, Node clients):
node ~/.zenux/bin/znxr-launch.js -- claude
```

To undo it: `node ~/.zenux/bin/znxr-launch.js --uninstall-ca`, or remove everything with
`bash uninstall.sh` (stops the daemon, unwires the hooks, removes the CA).

**Measured coverage:** curl, wget, Python urllib, Python requests, Node `http.request` and Node native `fetch` are measured as mediated — each proven both to withhold a
credential from an unapproved destination and to still carry ordinary traffic
(`daemon/test/proxy-client-compat.ts`). Node is covered because the auto-egress prefix sets
`NODE_USE_ENV_PROXY=1` in **both** hook runtimes, and because the proxy serves a CONNECT tunnel
by what is actually inside it rather than assuming TLS — undici tunnels even `http://` targets.

**Known limit:** coverage is limited to those recognized paths. A client that ignores proxy
configuration, a non-HTTP protocol (`scp`, `rsync`, DNS, raw sockets), or a machine that must
egress through a corporate proxy is not mediated. Residual: the **legacy** `http`/`https` modules still don't read proxy env,
so a client built directly on `http.request` isn't transparently resolved yet — its raw token
goes out and fails, which is fail-safe (a token is useless off-host).

## Develop

```bash
# Dashboard
cd apps/dashboard && npm install && npm run dev      # http://localhost:5173

# Daemon (once the znxr-*.ts sources are in daemon/)
cd daemon && npm install && npx ts-node znxr-launch.ts --install-ca
```

## Status / what's missing

What works today and what is still deferred. The full plan is in [`docs/ROADMAP.md`](docs/ROADMAP.md).

- **dashboard** — working; cross-OS connect page; live token-detail audit.
- **installer** — working. `curl -fsSL https://zenux-secrets.vercel.app/zenux-cli.sh | bash`
  fetches a public daemon tarball and wires hooks + autostart. Deployed via `vercel --prod`
  (no Vercel project is git-connected).
- **daemon** — committed and validated live: hooks tokenize real secrets before Claude sees
  them; vault + dashboard + WebSocket work.
- **egress (issue #3, done)** — the proxy + local CA are wired: the daemon runs the proxy on
  `:14322`, `znxr-launch` trusts the CA (gated, reversible) and runs commands through it, and
  `znxr-uninstall` tears it all down. Proven end-to-end (real `curl` under `znxr-launch`,
  env-scoped CA, token resolves at the bound host and is withheld elsewhere). Resolution is
  automatic for the agent's shell commands (see *Enable egress resolution*), and Node `fetch` calls are covered too
    (`NODE_USE_ENV_PROXY=1` in both hook runtimes); clients that ignore proxy configuration
    entirely are not.
- **detection** — 19 detectors (vendor keys, AWS secret key, connection-string passwords,
  base64/hex-encoded secrets), 0 false positives over the corpus. Deferred gaps tracked in #11.

## Security

- This is a security product: **no secret is ever committed.** `.gitignore` blocks
  `.env`, keys/certs, `vault.db`, `*.pid`, logs, and archives. Run `gitleaks detect`
  before every push.
- Vault keys and decrypted secrets never leave the machine and never hit logs.
- Hooks fail safe: if the daemon is unreachable, they must not leak the real value.
- Known limit (#256): Claude Code saves every tool call to its local transcript before hooks run,
  so the original value can still appear in that file. To report a vulnerability, follow
  `SECURITY.md`; please do not open a public issue.

## License

MIT. See [`LICENSE`](LICENSE). Copyright (c) 2026 Guy Panuilov.

The release bundle also contains third-party components (ws, React, the Go standard library).
Their license texts are in [`THIRD-PARTY-NOTICES`](THIRD-PARTY-NOTICES).

Zenux is an independent open-source project and is not affiliated with Anthropic, OpenAI,
GitHub or any other company mentioned here. All product names and trademarks belong to their
owners.
