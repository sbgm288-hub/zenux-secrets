import { useEffect, useState } from 'react'
import type { ZnxrEvent, VaultToken } from '../types'
import { getEventMeta } from '../eventMeta'
import { TokenDetail } from '../components/TokenDetail'
import { C } from '../theme'

import { apiFetch } from '../daemon'

// #419: was `String(r.id ?? Math.random())`. Every row the daemon returns has an id, so this
// only fires for a malformed or partial JSONL line — but when it did, the key changed on every
// render and React remounted the row instead of updating it. Derive it from the row's own
// fields plus its position, so the same row always produces the same key.
const rowId = (r: Record<string, unknown>, i: number) =>
  r.id != null ? String(r.id) : `x-${String(r.ts ?? '')}-${String(r.event ?? '')}-${String(r.token ?? '')}-${i}`

function formatTime(ts: string) {
  return new Date(ts).toLocaleString('en-US', {
    month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  })
}

const FILTERS = ['All', 'Protected', 'Sent', 'Defended', 'Errors'] as const
type Filter = typeof FILTERS[number]

export function Activity() {
  const [events, setEvents]   = useState<ZnxrEvent[]>([])
  const [vault, setVault]     = useState<VaultToken[]>([])
  const [loading, setLoading] = useState(true)
  const [search, setSearch]   = useState('')
  const [filter, setFilter]   = useState<Filter>('All')
  const [loadError, setLoadError] = useState('')
  const [viewing, setViewing] = useState<ZnxrEvent | null>(null)

  useEffect(() => {
    Promise.all([
      apiFetch('/api/audit?limit=500').then(r => r.ok ? r.json() : Promise.reject(new Error('Activity API unavailable'))),
      apiFetch('/api/vault').then(r => r.ok ? r.json() : Promise.reject(new Error('Vault metadata API unavailable'))),
    ])
      .then(([rows, vaultRows]: [Record<string, unknown>[], VaultToken[]]) => {
        setEvents(rows.map((r, i) => ({
          id:         rowId(r, i),
          ts:         String(r.ts ?? ''),
          event:      String(r.event ?? ''),
          tool:       r.tool       ? String(r.tool)       : undefined,
          secretType: r.secretType ? String(r.secretType) : r.type ? String(r.type) : undefined,
          token:      r.token      ? String(r.token)      : undefined,
          meta:       r.meta       ? String(r.meta)       : undefined,
        })))
        setVault(vaultRows)
      })
      .catch(error => { setEvents([]); setVault([]); setLoadError(error.message) })
      .finally(() => setLoading(false))
  }, [])

  const visible = events.filter(ev => {
    const m = getEventMeta(ev)
    const matchesFilter =
      filter === 'All'       ? true :
      filter === 'Protected' ? m.category === 'protected' :
      filter === 'Sent'      ? m.category === 'sent' :
      filter === 'Defended'  ? m.category === 'defended' :
      filter === 'Errors'    ? m.category === 'blocked' : true
    const q = search.trim().toLowerCase()
    const matchesSearch = !q ||
      ev.event.toLowerCase().includes(q) ||
      (ev.secretType ?? '').toLowerCase().includes(q) ||
      (ev.tool ?? '').toLowerCase().includes(q)
    return matchesFilter && matchesSearch
  })

  const counts: Record<Filter, number> = {
    All:       events.length,
    Protected: events.filter(e => getEventMeta(e).category === 'protected').length,
    Sent:      events.filter(e => getEventMeta(e).category === 'sent').length,
    Defended:  events.filter(e => getEventMeta(e).category === 'defended').length,
    Errors:    events.filter(e => getEventMeta(e).category === 'blocked').length,
  }

  // What we show in the detail modal: the real vault row if we have one,
  // otherwise a minimal stand-in built from the event itself (token rotated
  // or vault entry missing — still show what we do know, honestly).
  function detailFor(ev: ZnxrEvent): VaultToken {
    const match = vault.find(v => v.token === ev.token)
    if (match) return match
    return {
      token: ev.token!,
      type: ev.secretType ?? 'Secret',
      allowedHost: null,
      created: ev.ts,
      lastUsed: null,
      useCount: 0,
    }
  }

  return (
    <div style={{ flex: 1, overflowY: 'auto', background: C.bg }}>
      {viewing && (
        <TokenDetail
          info={detailFor(viewing)}
          history={events.filter(e => e.token === viewing.token)}
          onClose={() => setViewing(null)}
        />
      )}

      <div style={{ maxWidth: 900, margin: '0 auto', padding: '36px 40px 60px' }}>

        <div style={{ marginBottom: 28 }}>
          <h1 style={{ fontSize: 20, fontWeight: 600, color: C.text, fontFamily: 'system-ui', letterSpacing: -0.3, marginBottom: 5 }}>
            Activity
          </h1>
          <p style={{ color: C.textSub, fontSize: 13, fontFamily: 'system-ui', lineHeight: 1.5 }}>
            Every protection event recorded — what your agents touched, what Zenux did about it. Click a row to see that secret's full history.
          </p>
          {loadError && <p style={{ color: C.red, fontSize: 11, fontFamily: 'system-ui', marginTop: 8 }}>{loadError}. No generated rows were substituted.</p>}
        </div>

        {/* Search */}
        <input
          value={search}
          onChange={e => setSearch(e.target.value)}
          placeholder="Search by event, secret type, tool…"
          style={{
            width: '100%', padding: '10px 16px',
            background: C.surface, border: `1px solid ${C.border}`,
            borderRadius: 10, color: C.text, fontSize: 13,
            fontFamily: 'system-ui', outline: 'none', marginBottom: 14,
          }}
        />

        {/* Filter tabs */}
        <div style={{ display: 'flex', gap: 0, borderBottom: `1px solid ${C.border}`, marginBottom: 20 }}>
          {FILTERS.map(f => {
            const active = filter === f
            return (
              <button key={f} onClick={() => setFilter(f)} style={{
                padding: '8px 16px', border: 'none', background: 'none',
                borderBottom: `2px solid ${active ? C.accent : 'transparent'}`,
                color: active ? C.text : C.textSub,
                fontSize: 12, fontFamily: 'system-ui', fontWeight: active ? 600 : 400,
                cursor: 'pointer', transition: 'all 0.12s', marginBottom: -1,
                whiteSpace: 'nowrap',
              }}>
                {f}
                <span style={{
                  marginLeft: 6, fontSize: 10,
                  color: active ? C.textSub : C.textMuted,
                }}>{counts[f]}</span>
              </button>
            )
          })}
        </div>

        {loading ? (
          <div style={{ color: C.textSub, fontFamily: 'system-ui', fontSize: 13 }}>Loading…</div>
        ) : visible.length === 0 ? (
          <div style={{ padding: '60px 0', textAlign: 'center', color: C.textSub, fontFamily: 'system-ui', fontSize: 13 }}>
            No events match.
          </div>
        ) : (
          <div style={{
            background: C.surface, border: `1px solid ${C.border}`,
            borderRadius: 12, overflow: 'hidden',
          }}>
            {visible.map((ev, i) => {
              const m = getEventMeta(ev)
              const isAnomaly = m.category === 'blocked'
              const clickable = !!ev.token
              return (
                <div
                  key={ev.id}
                  onClick={() => clickable && setViewing(ev)}
                  style={{
                    display: 'flex', alignItems: 'flex-start', gap: 14,
                    padding: '13px 20px', cursor: clickable ? 'pointer' : 'default',
                    borderBottom: i < visible.length - 1 ? `1px solid ${C.border}` : 'none',
                    background: isAnomaly ? '#ef444404' : 'transparent',
                    transition: 'background 0.12s',
                  }}
                  onMouseEnter={e => { if (clickable) e.currentTarget.style.background = C.surfaceHigh }}
                  onMouseLeave={e => { e.currentTarget.style.background = isAnomaly ? '#ef444404' : 'transparent' }}
                >
                  <div style={{
                    width: 6, height: 6, borderRadius: '50%', marginTop: 5, flexShrink: 0,
                    background: m.color,
                  }} />
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontSize: 13, color: C.text, fontFamily: 'system-ui', fontWeight: 500, marginBottom: 3 }}>
                      {m.title(ev)}
                    </div>
                    <div style={{ fontSize: 11, color: C.textSub, fontFamily: 'system-ui', lineHeight: 1.55 }}>
                      {m.detail(ev)}
                    </div>
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 4, flexShrink: 0 }}>
                    <span style={{ fontSize: 11, color: C.textSub, fontFamily: 'system-ui' }}>
                      {formatTime(ev.ts)}
                    </span>
                    <div style={{ display: 'flex', gap: 5 }}>
                      {ev.tool && (
                        <span style={{
                          fontSize: 10, fontFamily: 'monospace',
                          color: C.textSub, background: '#ffffff08',
                          padding: '2px 6px', borderRadius: 4,
                          border: `1px solid ${C.border}`,
                        }}>{ev.tool}</span>
                      )}
                      {ev.secretType && (
                        <span style={{
                          fontSize: 10, fontFamily: 'system-ui',
                          color: m.color, background: m.color + '14',
                          padding: '2px 7px', borderRadius: 4,
                          border: `1px solid ${m.color}25`,
                        }}>{ev.secretType}</span>
                      )}
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}
