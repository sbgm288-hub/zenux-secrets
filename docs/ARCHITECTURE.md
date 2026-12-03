# Architecture

Zenux secrets is a **local-first** secrets gate. Three pieces, one repo.

```
 Claude Code / Desktop
        │  every tool call (input + output)
        ▼
 ┌──────────────┐   real secret → ZNXR_ token    ┌──────────────┐
 │  hooks       │ ─────────────────────────────► │  vault       │  ~/.zenux/vault.db
 │ znxr-hook.ts │                                 │ AES-256-GCM  │  (local only)
 │ ...post-hook │ ◄───────────────────────────── │              │
 └──────────────┘   token (agent never sees real) └──────────────┘
        │                                                 ▲
        │ agent runs with tokens only                     │ resolve token → real
        ▼                                                 │ (bound host only)
 ┌──────────────┐    egress     ┌──────────────┐          │
 │ znxr-proxy.ts│ ────────────► │ provider host │ ◄────────┘
 │  :14322 MITM │                └──────────────┘
 └──────────────┘
        │ status + events
        ▼
 ┌──────────────────────────────┐
 │ znxr-daemon.ts  :14323 (HTTP/WS) │  serves dashboard + /api + ws
 └──────────────────────────────┘
        ▲
        │ http(s) + WebSocket
 apps/dashboard  (local at :14323, or hosted on Vercel as a thin client)
```

## Trust boundary

Everything below the agent line runs on the user's machine. The real credential
exists in exactly two places: the encrypted vault at rest, and in-flight from the
proxy to the bound provider host. It is never in Claude's context, never on disk
in plaintext, never in logs, and never sent to any Zenux-operated server.

## Ports

| Port | Bound to | Purpose |
|------|----------|---------|
| 14322 | localhost | HTTPS MITM proxy — resolves tokens at egress |
| 14323 | localhost | daemon HTTP — local dashboard + API + `ws://` (the only daemon face) |

There is no `:14324` TLS listener. A public HTTPS page can't reach `localhost` (browser
Private Network Access), so the live monitor is the daemon-served local dashboard at
`http://127.0.0.1:14323`; the hosted Vercel page is a marketing/demo surface only.

## Data contract

Defined by `apps/dashboard/src/types.ts` and consumed over `/api/status`,
`/api/audit`, `/api/vault`, `/api/vault/rotate`, and the `/ws` WebSocket. The
daemon is the server for all of these — see `daemon/README.md`.

## Deploys

- `apps/dashboard` → `zenux-dashboard.vercel.app` (Vite SPA)
- `apps/installer` → `zenux-secrets.vercel.app` (static landing + install scripts)

Each app is self-contained with its own `vercel.json`; set the Vercel project
Root Directory to the app's subfolder.
