// Liveness probe behind `zenux status` (#409).
//
// Why this exists as a lib and not inside the entrypoint: every `znxr-*.ts` file ends with
// `if (require.main === module) main()`, and build-tarball.sh esbuilds each one standalone,
// inlining everything it imports. An entrypoint that imports another entrypoint therefore
// inlines that guard into a bundle where it is TRUE, and the wrong main() runs. Shared logic
// goes here so a future `zenux doctor` can reuse it without that trap.
//
// Why there is no `Host:` override: lib/localguard.ts accepts only literal loopback addresses,
// because a NAME is DNS-resolvable and a literal address is not (#305). The 0.3.0 shell
// implementation of `zenux status` sent `-H 'Host: localhost'`, which the guard correctly
// 403s — so the command printed "daemon not reachable" on every healthy install while
// `curl http://127.0.0.1:14323/api/status` returned 200 at the same moment. Node's default
// Host for a request to 127.0.0.1 is `127.0.0.1:<port>`, which passes. Do not set one.
//
// SCOPE: this is 0.3.0. There is deliberately no privileged-custody-broker probe and no
// protection-tier ladder here — those belong to the 0.4.x architecture and backporting them
// would make this command report NOT PROTECTED on exactly the installs 0.3.0 supports.

import * as http from 'http'

export const PORT = Number(process.env.ZNXR_PORT || 14323)

export type StatusState = 'PROTECTED' | 'DEGRADED' | 'NOT PROTECTED'

export interface DaemonStatus {
  daemon?: boolean
  proxy?: boolean
  hooks?: boolean
  hookClients?: Record<string, boolean>
  gate?: { ok?: boolean; applicable?: boolean; reason?: string | null; missing?: string[]; modified?: string[] }
  ca?: boolean
  /** #380: the CA FILE exists, which the hook requires before it will route anything. */
  caFile?: boolean
  vault?: boolean
  vaultIntegrity?: {
    error?: string | null
    skipped?: number
    /** #411: false on a fresh install — the key is created lazily on the first credential. */
    keyPresent?: boolean
    /** #308: the key is gone while vault.db still holds entries. Every token is dead. */
    entriesWithoutKey?: boolean
  }
  version?: string
  tokenizedFiles?: string[]
}

export interface Classification {
  state: StatusState
  /** One reason, or '' when PROTECTED. Never a list — `zenux verify` is the enumerating command. */
  reason: string
}

/**
 * Precedence is the contract, not the presentation.
 *
 * An unestablished interception boundary outranks every operational degradation: a proxy that
 * is down still leaves plaintext withheld (DEGRADED — tokens stop resolving, so work breaks
 * loudly), while an unwired or unverifiable gate means nothing is intercepted at all
 * (NOT PROTECTED). This mirrors znxr-verify.ts's BROKEN > DEGRADED > PROTECTED order; `status`
 * says NOT PROTECTED where `verify` says BROKEN because a liveness read cannot prove a security
 * failure, only that the state cannot be asserted.
 *
 * `ca` is deliberately NOT in this ladder. Since auto-egress (#45) the PreToolUse hook prepends
 * env-scoped proxy+CA routing to the agent's own shell commands, so a system-wide trusted CA is
 * an optional convenience for clients that ignore proxy env — not a protection requirement. It
 * is false on a normal install, and gating PROTECTED on it made the dashboard hero show a red
 * indicator beside green text on a perfectly healthy machine.
 */
export function classify(status: DaemonStatus | null): Classification {
  if (!status) {
    return {
      state: 'NOT PROTECTED',
      reason: `the Zenux daemon is not answering on 127.0.0.1:${PORT}, so protection state cannot be confirmed — start it, then re-run this command`,
    }
  }
  const gate = status.gate || {}
  if (gate.applicable && !gate.ok) {
    const detail = gate.reason
      || [...(gate.missing || []), ...(gate.modified || [])].join(', ')
      || 'integrity check failed'
    return {
      state: 'NOT PROTECTED',
      reason: `the installed gate does not match the manifest it shipped with (${detail}) — reinstall, then run \`zenux verify\``,
    }
  }
  if (!status.hooks) {
    return {
      state: 'NOT PROTECTED',
      reason: 'no supported client is wired to the Zenux hooks — reinstall, then fully restart Claude Code or Codex so the hook configuration loads',
    }
  }
  if (status.vaultIntegrity && status.vaultIntegrity.error) {
    return {
      state: 'DEGRADED',
      reason: `the vault integrity check reported an error (${status.vaultIntegrity.error}) — run \`zenux verify\``,
    }
  }
  if (status.vault === false) {
    // #308 is not a degradation, it is data loss that has already happened: vault.key is gone
    // while vault.db still holds entries, so every ZNXR_ token already sitting in the
    // customer's files is permanently unresolvable and no new one can be sealed. Naming it
    // separately matters because the recovery is completely different — restore the key from a
    // backup, do not "run verify".
    if (status.vaultIntegrity?.entriesWithoutKey) {
      return {
        state: 'NOT PROTECTED',
        reason: 'vault.key is missing while the vault still holds entries — every ZNXR_ token already in your files is unresolvable and nothing new can be sealed. Restore vault.key from a backup, or move vault.db aside to start a new vault',
      }
    }
    return {
      state: 'DEGRADED',
      reason: 'the vault is not readable, so a recognized credential fails closed: the tool call is refused rather than run with plaintext — run `zenux verify`',
    }
  }
  // #380 made egress routing part of the guarantee, and the hook will not inject routing
  // without the CA file. Absent, every Bash command runs unmediated — so this cannot report
  // PROTECTED. Reported only when the daemon actually tells us (older daemons omit the field),
  // so an upgrade in progress does not read as a fault.
  if (status.caFile === false) {
    return {
      state: 'DEGRADED',
      reason: 'the local CA is missing, so outbound commands are not routed through the egress boundary — plaintext in tool input is still tokenized, but a credential created during execution would leave unexamined. Run `zenux start` to regenerate it, then `zenux verify`',
    }
  }
  if (!status.proxy) {
    return {
      state: 'DEGRADED',
      reason: 'the egress proxy is not listening — plaintext is still withheld, but tokens will not resolve and commands using them will fail',
    }
  }
  return { state: 'PROTECTED', reason: '' }
}

/** Wired clients, in the order a customer recognizes them. Empty when none. */
export function wiredClients(status: DaemonStatus | null): string[] {
  const NAMES: Record<string, string> = { claude: 'Claude Code', codex: 'Codex' }
  return Object.entries(status?.hookClients || {})
    .filter(([, on]) => on)
    .map(([id]) => NAMES[id] || id)
}

export function fetchStatus(): Promise<DaemonStatus | null> {
  return new Promise(resolve => {
    const req = http.request({ host: '127.0.0.1', port: PORT, path: '/api/status', timeout: 3000 }, res => {
      let body = ''
      res.setEncoding('utf8')
      res.on('data', c => { body += c })
      res.on('end', () => {
        if (res.statusCode !== 200) return resolve(null)
        try { resolve(JSON.parse(body) as DaemonStatus) } catch { resolve(null) }
      })
    })
    req.on('error', () => resolve(null))
    req.on('timeout', () => { req.destroy(); resolve(null) })
    req.end()
  })
}
