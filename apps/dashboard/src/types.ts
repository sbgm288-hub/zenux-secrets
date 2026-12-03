export type Page = 'dashboard' | 'activity' | 'vault' | 'setup'

export interface ZnxrEvent {
  id: string
  ts: string
  event: string
  tool?: string
  secretType?: string
  token?: string
  meta?: string
  // Interception evidence (non-leaking) captured at the hook.
  preview?: string        // masked value, e.g. sk-ant-api03••••MY00
  secretLength?: number
  field?: string          // input field it was found in
  project?: string        // cwd basename where it was caught
  session?: string        // Claude Code session_id
  surface?: string        // 'cli' | 'desktop'
  host?: string           // egress destination (proxy events)
  targetPath?: string     // #196: the file the tool call was about to write, when it had one
}

export interface VaultToken {
  token: string
  type: string
  allowedHost: string | null
  created: string
  lastUsed: string | null
  useCount: number
  // Interception evidence captured at the hook (non-leaking).
  preview?: string
  secretLength?: number
  caughtVia?: string      // tool that carried it
  field?: string
  project?: string
  // Not captured by the real daemon today — present only in demo data,
  // shown honestly as "not linked" everywhere else.
  identity?: string
}

export interface LiveSession {
  id: string
  surface: string
  since: string
}

export type ProtectionState = 'PROTECTED' | 'DEGRADED' | 'NOT PROTECTED'

export interface SystemStatus {
  daemon: boolean
  proxy: boolean
  hooks: boolean
  ca: boolean
  vault: boolean
  version?: string
  // #409: the daemon's own verdict, from the SAME lib/status-probe.ts ladder `zenux status`
  // uses. The dashboard used to derive this itself as [daemon, proxy, hooks, ca, vault].every(),
  // which disagreed with the CLI on every normal install — the system-wide CA is optional since
  // auto-egress (#45), so a healthy machine rendered a red indicator beside green text.
  // Optional: an older daemon does not send it, and the UI says so rather than guessing.
  protection?: { state: ProtectionState; reason: string }
  gate?: { ok?: boolean; applicable?: boolean; reason?: string | null }
  connected?: boolean
  cloud?: boolean | {
    enabled: boolean
    connected: boolean
    lastSuccessAt: string | null
    lastError: string | null
    pending: number
  }
  devices?: Array<{
    device: string
    lastSeenAt: string
    daemon?: boolean
    proxy?: boolean
    hooks?: boolean
    ca?: boolean
    vault?: boolean
    version?: string
  }>
  // #248: what the audit tail has actually DONE. `daemon: true` stayed true through a
  // nine-hour outage in which this dashboard received nothing.
  watcher?: {
    lastPollAt: string | null
    lastEventAt: string | null
    eventsBroadcast: number
    rearms: number
    broadcastErrors: number
    clients: number
    seen: number
  }
  // #196: the user's own processes do not go through the proxy, so a file holding a token
  // 401s with nothing in it that says Zenux. This is the surface they are already looking at.
  tokenizedFiles?: string[]
  tokenizedFilesMessage?: string
  sessions?: LiveSession[]
}
