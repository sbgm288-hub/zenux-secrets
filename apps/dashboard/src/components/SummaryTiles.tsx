import type { ZnxrEvent, SystemStatus } from '../types'
import { getEventMeta } from '../eventMeta'
import { C } from '../theme'

/**
 * Four numbers, and every one of them has to be derivable from something Zenux actually
 * recorded (#409).
 *
 * The rule that shaped this file: if a tile cannot be computed truthfully it does not exist.
 * That is why there is no "Active sessions" — /api/status returns `sessions: []` unconditionally
 * on 0.3.0, so there is no session registry to read and the honest substitute is the number of
 * distinct sessions visible in the events on screen, which is what the label says.
 *
 * ── The window matters, and it is the thing that is easy to get wrong ──
 * `events` is not the audit log. It is the newest 300 rows, capped both by the daemon's WS
 * history frame and by the client's own retention. So a count derived from it is a count over
 * a SLIDING WINDOW, and it can go DOWN when a new event arrives and an old one falls off the
 * end. "Credentials protected: 239" that never moves — measured live: a fresh interception
 * pushed the oldest row out and the total stayed put — is worse than no number at all, because
 * it reads as an all-time total and is not one.
 *
 * So: the headline number comes from the VAULT, which is the authoritative set of credentials
 * this machine has protected and is not windowed. The other two stay window counts and their
 * labels say "in the events below" rather than implying a total.
 */

export interface Summary {
  /** Distinct session ids visible in the supplied events. */
  sessions: number
  /** Token presentations refused (wrong host, or no binding) in the supplied events. */
  refused: number
}

export function summarize(events: ZnxrEvent[]): Summary {
  const sessions = new Set<string>()
  let refused = 0
  for (const ev of events) {
    if (getEventMeta(ev).category === 'defended') refused++
    if (ev.session) sessions.add(ev.session)
  }
  return { sessions: sessions.size, refused }
}

function Tile({ value, label, sub, color, small }: {
  value: string; label: string; sub: string; color?: string; small?: boolean
}) {
  return (
    <div style={{
      background: C.surface, border: `1px solid ${C.border}`,
      borderRadius: 12, padding: '18px 20px', minWidth: 0,
    }}>
      <div style={{
        // A word is not a number: "NOT PROTECTED" at the numeral size wraps to three lines in a
        // narrow column, so the text variant gets its own scale rather than its own tile shape.
        fontSize: small ? 17 : 30,
        fontWeight: 700, lineHeight: 1.1, letterSpacing: small ? 0.2 : -0.8,
        color: color ?? C.text, fontFamily: 'system-ui', overflowWrap: 'anywhere',
      }}>{value}</div>
      <div style={{ fontSize: 12.5, color: C.text, fontFamily: 'system-ui', marginTop: 9 }}>{label}</div>
      <div style={{ fontSize: 11, color: C.textSub, fontFamily: 'system-ui', marginTop: 3, lineHeight: 1.45 }}>{sub}</div>
    </div>
  )
}

const STATE_COLOR: Record<string, string> = {
  PROTECTED: C.green,
  DEGRADED: C.yellow,
  'NOT PROTECTED': C.red,
}

export function SummaryTiles({ events, status, connected, vaultSize }: {
  events: ZnxrEvent[]
  status: SystemStatus | null
  connected: boolean
  /** Entries in the local vault — the un-windowed count of credentials protected. */
  vaultSize: number | null
}) {
  const { sessions, refused } = summarize(events)

  // Three distinct unknowns, and they are not the same unknown. The daemon can be unreachable;
  // it can be reachable but too old to send a verdict; or it can send one. Collapsing those into
  // a single dash is how a dashboard ends up implying a state nobody told it.
  const state = !connected || !status
    ? 'NO DAEMON'
    : status.protection?.state ?? 'UNREPORTED'
  const stateSub = !connected || !status
    ? 'not connected to 127.0.0.1:14323 — this page cannot see protection state'
    : status.protection
      ? (status.protection.reason || 'the same check `zenux status` runs')
      : 'this daemon predates the shared status ladder — run `zenux status`'

  return (
    <div style={{
      display: 'grid', gap: 12,
      gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))',
    }}>
      <Tile
        small={vaultSize === null}
        value={vaultSize === null ? 'Unknown' : vaultSize.toLocaleString()}
        label="Credentials protected"
        sub={vaultSize === null
          ? 'the local vault could not be read from this page'
          : 'held in the local vault, each swapped for a token before a tool ran'}
        color={vaultSize === null ? C.textSub : C.green}
      />
      <Tile
        value={sessions.toLocaleString()}
        label="Agent sessions"
        sub="distinct sessions across the events shown below"
      />
      <Tile
        value={refused.toLocaleString()}
        label="Token uses refused"
        sub="in the events below — presented at a host it is not bound to, or with no binding"
        color={refused > 0 ? C.teal : undefined}
      />
      <Tile
        small
        value={state}
        label="Protection status"
        sub={stateSub}
        color={STATE_COLOR[state] ?? C.textSub}
      />
    </div>
  )
}
