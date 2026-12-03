# Zenux daemon (`znxr-*`)

The local, on-machine core of the secrets product. **Nothing here leaves the
machine** — secrets are intercepted, tokenized, and resolved entirely locally.

> **Status:** the daemon TypeScript sources live only on the original build
> machine and are not yet committed. This folder is their home, and this README
> is the exact contract they must satisfy — derived from the installer scripts
> (`apps/installer/*.ps1`) and the dashboard client (`apps/dashboard/src`).
> Drop the `znxr-*.ts` files here and the installer/dashboard wire up unchanged.

## Files this folder must contain

| File | Role |
|------|------|
| `znxr-launch.ts` | CLI entry. `--install-ca` trusts the local root CA; `-- <cmd>` runs a command under the proxy (used by the e2e test). |
| `znxr-daemon.ts` | Run with `--daemon`. Serves the dashboard + API + WebSocket on `:14323` (http) and `:14324` (https). Owns the vault. |
| `znxr-proxy.ts` | Local HTTPS MITM proxy on `:14322`. Resolves `ZNXR_` tokens back to real credentials at egress, bound to the credential's allowed host only. |
| `znxr-hook.ts` | Claude Code **PreToolUse** hook (`Write\|Edit\|Bash\|MultiEdit\|WebFetch`). Swaps real secrets in tool *input* for `ZNXR_` tokens before Claude sees them. |
| `znxr-post-hook.ts` | Claude Code **PostToolUse** hook (all tools). Tokenizes secrets that appear in tool *output* before Claude reads them. |
| `znxr-e2e-test.ts` | End-to-end self-test (issue → tokenize → resolve at egress). |
| `package.json` | Deps: `ts-node`, `typescript`, `@types/node`, an AES-256-GCM vault store (e.g. `better-sqlite3`), and the proxy/TLS libs. |

## Local data contract (consumed by `apps/dashboard`)

The daemon (`:14323` http / `:14324` https) MUST expose:

- `GET  /api/status` → `SystemStatus { daemon, proxy, hooks, ca, vault: boolean, sessions?: LiveSession[] }`
- `GET  /api/audit?limit=N` → `ZnxrEvent[]` (newest first)
- `GET  /api/vault` → `VaultToken[]`
- `POST /api/vault/rotate` → rotate one token
- `WS   /ws` → on connect, send the history as a single JSON **array**; thereafter push each new `ZnxrEvent` as a JSON **object**.

Type definitions are the source of truth in
[`apps/dashboard/src/types.ts`](../apps/dashboard/src/types.ts).

## Ports & paths

- `14322` — HTTPS MITM proxy (egress)
- `14323` — daemon HTTP (local dashboard + API + `ws://`)
- `14324` — daemon HTTPS (for the hosted dashboard over `wss://`, needs the trusted CA)
- `~/.zenux/vault.db` — AES-256-GCM encrypted vault
- `~/.zenux/{proxy,daemon}.pid` — runtime PIDs
- Hooks live in `~/.claude/settings.json`

## Security invariants

- The vault key and decrypted secrets never leave the machine and never appear in logs.
- The proxy resolves a token to its real value **only** for that token's bound host.
- Hooks must fail safe: if the daemon is unreachable, do not leak the real secret.
