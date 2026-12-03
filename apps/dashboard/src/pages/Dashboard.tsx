import { useEffect, useMemo, useState } from 'react'
import type { ZnxrEvent, SystemStatus, VaultToken } from '../types'
import { getEventMeta } from '../eventMeta'
import { TokenDetail } from '../components/TokenDetail'
import { SummaryTiles } from '../components/SummaryTiles'
import { LiveActivity, timeAgo } from '../components/LiveActivity'
import { C } from '../theme'
import { apiFetch, IS_CLOUD } from '../daemon'

const SECRET_LABELS: Record<string, string> = {
  'Anthropic API Key': 'Anthropic key',
  'OpenAI API Key':    'OpenAI key',
  'AWS Access Key':    'AWS key',
  'GitHub Token':      'GitHub token',
  'GitHub PAT':        'GitHub token',
  'Stripe Secret Key': 'Stripe key',
  'Slack Token':       'Slack token',
}

const TYPE_COLORS: Record<string, string> = {
  'Anthropic API Key': '#6366f1',
  'OpenAI API Key':    '#14b8a6',
  'AWS Access Key':    '#f59e0b',
  'GitHub Token':      '#e2e8f0',
  'GitHub PAT':        '#e2e8f0',
  'Stripe Secret Key': '#a855f7',
  'Slack Token':       '#3b82f6',
}

const FEED_LIMIT = 40

export function Dashboard({ events, newIds, deliveryMs, status, statusReachable, connected, onConnect }: {
  events: ZnxrEvent[]
  newIds: Set<string>
  /** Per-event ms between the hook's write and this page receiving it. Live arrivals only. */
  deliveryMs: Map<string, number>
  /** Polled once in App so this page and the sidebar badge read the same response. */
  status: SystemStatus | null
  /** Whether the LAST poll succeeded. `status` may still hold the previous good response. */
  statusReachable: boolean
  connected: boolean
  onConnect?: () => void
}) {
  // null until the first successful read: "we could not look" and "there is nothing" are
  // different answers and the headline tile shows them differently.
  const [vault, setVault] = useState<VaultToken[] | null>(null)
  const [viewing, setViewing] = useState<ZnxrEvent | null>(null)
  const [now, setNow] = useState(() => Date.now())

  // Re-render on a timer so "12s ago" keeps counting. Cheap, and it is the only clock the rows
  // have — a row rendered once would say "just now" forever.
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(t)
  }, [])

  useEffect(() => {
    let stopped = false
    apiFetch('/api/vault')
      .then(r => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then(v => { if (!stopped) setVault(v) })
      .catch(() => {})
    return () => { stopped = true }
    // Keyed on the NEWEST event's id, not on events.length: the list is capped at 300, so once
    // it is full its length never changes again and a length-keyed effect stops firing — the
    // vault-backed headline froze at whatever it read when the page loaded. An id changes on
    // every arrival, capped or not.
  }, [events[0]?.id])

  const feed = useMemo(() => events.slice(0, FEED_LIMIT), [events])
  const latest = events[0]
  const brokenFiles = status?.tokenizedFiles ?? []

  const secretCounts = useMemo(() => {
    const counts: Record<string, number> = {}
    for (const ev of events) {
      if (ev.secretType && getEventMeta(ev).category === 'protected') {
        counts[ev.secretType] = (counts[ev.secretType] ?? 0) + 1
      }
    }
    return Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 6)
  }, [events])

  function detailFor(ev: ZnxrEvent): VaultToken {
    const match = vault?.find(v => v.token === ev.token)
    if (match) return match
    // No vault row: a proxy/error event, or a token this dashboard cannot see. Carry only what
    // the event itself recorded — never invent a binding or a use count.
    return {
      token: ev.token ?? '—',
      type: ev.secretType ?? 'Security event',
      allowedHost: null,
      created: ev.ts,
      lastUsed: null,
      useCount: 0,
      preview: ev.preview,
      secretLength: ev.secretLength,
      caughtVia: ev.tool,
      field: ev.field,
      project: ev.project,
    }
  }

  return (
    <div style={{ flex: 1, overflowY: 'auto', background: C.bg }}>
      <style>{`
        @keyframes fadeSlide { from { opacity:0; transform:translateY(-6px); } to { opacity:1; transform:none; } }
        @keyframes pulse { 0%,100%{ opacity:1; transform:scale(1); } 50%{ opacity:0.4; transform:scale(0.85); } }
        .row-new { animation: fadeSlide 0.3s ease; }
        .live-dot { animation: pulse 2.2s ease-in-out infinite; }
        @media (prefers-reduced-motion: reduce) {
          .row-new, .live-dot { animation: none !important; }
        }
      `}</style>

      {viewing && (
        <TokenDetail
          info={detailFor(viewing)}
          event={viewing}
          proxyUp={statusReachable ? status?.proxy : undefined}
          deliveryMs={deliveryMs.get(viewing.id)}
          history={events.filter(e => e.token && e.token === viewing.token)}
          onClose={() => setViewing(null)}
        />
      )}

      <div style={{ maxWidth: 1080, margin: '0 auto', padding: '28px 24px 60px', display: 'flex', flexDirection: 'column', gap: 20 }}>

        {IS_CLOUD && (
          <div style={{
            fontSize: 13, fontWeight: 600, color: '#f59e0b', fontFamily: 'system-ui',
            background: '#f59e0b14', border: '1px solid #f59e0b66',
            borderRadius: 8, padding: '12px 16px', textAlign: 'center',
          }}>
            REAL DATA ONLY — hosted events are accepted from an authenticated Zenux device. No sample or generated rows are used on this dashboard.
          </div>
        )}

        {/* The daemon is where every number here comes from. If it is not answering, say so
            before showing anything derived from a stale copy of its data. */}
        {!connected && (
          <div role="status" style={{
            fontSize: 13, color: C.red, fontFamily: 'system-ui',
            background: '#ef444410', border: '1px solid #ef444440',
            borderRadius: 8, padding: '13px 16px', lineHeight: 1.55,
          }}>
            <b>Not connected to the Zenux daemon.</b>{' '}
            This page reconnects on its own; anything below is the last thing it received and is
            not live.{' '}
            {onConnect && (
              <button onClick={onConnect} style={{
                border: 'none', background: 'none', color: C.accent, cursor: 'pointer',
                font: 'inherit', textDecoration: 'underline', padding: 0,
              }}>How to connect this session</button>
            )}
          </div>
        )}

        {brokenFiles.length > 0 && (
          <div style={{
            fontSize: 13, color: '#f59e0b', fontFamily: 'system-ui',
            background: '#f59e0b14', border: '1px solid #f59e0b55',
            borderRadius: 8, padding: '14px 16px', display: 'flex', flexDirection: 'column', gap: 8,
          }}>
            <div style={{ fontWeight: 600 }}>
              {brokenFiles.length} of your files hold{brokenFiles.length === 1 ? 's' : ''} a ZNXR_ token, not the real credential
            </div>
            <div style={{ color: C.textSub, lineHeight: 1.5 }}>
              Your own processes — <code>npm run dev</code>, a systemd unit, a Docker build — do not go through the
              Zenux proxy, so they read the token verbatim and fail to authenticate. That 401 is Zenux, not your code.
            </div>
            <ul style={{ margin: 0, paddingLeft: 18, fontFamily: 'ui-monospace, monospace', fontSize: 12, color: C.textSub }}>
              {brokenFiles.slice(0, 5).map(f => <li key={f}>{f}</li>)}
              {brokenFiles.length > 5 && <li>and {brokenFiles.length - 5} more</li>}
            </ul>
            <div style={{ fontFamily: 'ui-monospace, monospace', fontSize: 12 }}>
              put the real values back: <b>zenux restore --all</b>
            </div>
          </div>
        )}

        {/* Who this page is watching. The session is the newest one that produced an event —
            0.3.0 has no session registry (`/api/status.sessions` is unconditionally empty), so
            "the latest session that did something" is the strongest true statement available
            and the label says exactly that rather than implying a live roster. */}
        <div style={{
          display: 'flex', flexWrap: 'wrap', alignItems: 'baseline', gap: '4px 10px',
          fontSize: 12, color: C.textSub, fontFamily: 'system-ui',
        }}>
          <span style={{ color: C.text, fontWeight: 600 }}>This machine</span>
          {latest?.session && (
            <span>latest session <code style={{ fontFamily: 'ui-monospace, monospace' }}>{latest.session.slice(0, 8)}</code></span>
          )}
          {latest?.surface && <span>· {latest.surface === 'desktop' ? 'Claude Desktop' : 'Claude Code'}</span>}
          {latest && <span>· last event {timeAgo(latest.ts, now)}</span>}
          {status?.version && <span style={{ marginLeft: 'auto' }}>v{status.version}</span>}
        </div>

        <SummaryTiles events={events} status={status} connected={connected} vaultSize={vault?.length ?? null} />

        <div style={{
          display: 'grid', gap: 16, alignItems: 'start',
          gridTemplateColumns: 'minmax(0, 1fr) minmax(0, 260px)',
        }} className="dash-cols">
          <style>{`
            @media (max-width: 820px) {
              .dash-cols { grid-template-columns: minmax(0, 1fr) !important; }
            }
          `}</style>

          <LiveActivity
            events={feed}
            newIds={newIds}
            connected={connected}
            now={now}
            onOpen={setViewing}
          />

          <aside style={{
            background: C.surface, border: `1px solid ${C.border}`,
            borderRadius: 12, padding: '17px 19px',
          }}>
            <h2 style={{
              fontSize: 10, fontWeight: 700, letterSpacing: 1.2, color: C.textSub,
              fontFamily: 'system-ui', textTransform: 'uppercase', margin: '0 0 14px',
            }}>
              Credential types protected
            </h2>
            {secretCounts.length === 0 ? (
              <div style={{ fontSize: 12, color: C.textSub, fontFamily: 'system-ui', lineHeight: 1.5 }}>
                No credential has been protected yet.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
                {/* Counts, not percentages of a mixed history — a percentage here answers a
                    question nobody asked and moves whenever anything else moves. */}
                {secretCounts.map(([type, count]) => (
                  <div key={type} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: 7, minWidth: 0 }}>
                      <span aria-hidden style={{
                        width: 7, height: 7, borderRadius: '50%', flexShrink: 0,
                        background: TYPE_COLORS[type] ?? C.accent,
                      }} />
                      <span style={{ fontSize: 12, color: C.text, fontFamily: 'system-ui', overflowWrap: 'anywhere' }}>
                        {SECRET_LABELS[type] ?? type}
                      </span>
                    </span>
                    <span style={{ fontSize: 12, color: C.textSub, fontFamily: 'ui-monospace, monospace', flexShrink: 0 }}>
                      {count}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </aside>
        </div>
      </div>
    </div>
  )
}
