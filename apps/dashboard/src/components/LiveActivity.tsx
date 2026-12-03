import type { CSSProperties } from 'react'
import type { ZnxrEvent } from '../types'
import { getEventMeta } from '../eventMeta'
import { C } from '../theme'

/**
 * The main feed (#409).
 *
 * Named "Live Activity" and not "Vulnerabilities", "Threats" or "Incidents", because none of
 * those is what these rows are. Zenux did not find a vulnerability; it protected a credential,
 * or refused a token, or hit an error. A feed that calls a successful interception a threat
 * teaches the reader to discount it, and then the one row that IS urgent reads the same as the
 * other nine hundred.
 *
 * Each row has to be legible in about a second, so it is four fixed slots in a fixed order —
 * what happened, what kind of credential, where it was caught, and the token — rather than a
 * sentence whose shape changes per event type.
 */

export function timeAgo(ts: string, now: number) {
  const d = now - new Date(ts).getTime()
  if (d < 0) return 'just now'          // clock skew between writer and reader
  if (d < 5_000) return 'just now'
  if (d < 60_000) return `${Math.floor(d / 1000)}s ago`
  if (d < 3_600_000) return `${Math.floor(d / 60_000)}m ago`
  if (d < 86_400_000) return `${Math.floor(d / 3_600_000)}h ago`
  return new Date(ts).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
}

/** `Bash · command` / `UserPromptSubmit · prompt` — where the credential was caught. */
function whereCaught(ev: ZnxrEvent): string {
  return [ev.tool, ev.field].filter(Boolean).join(' · ')
}

export function EmptyFeed() {
  // The first thing a new install shows, and it used to be a dead end: zeros with no way to
  // tell "working, nothing has happened yet" apart from "silently broken". A security tool that
  // cannot demonstrate itself on demand does not get trusted.
  return (
    <div style={{ padding: '40px 24px 44px', textAlign: 'center', fontFamily: 'system-ui' }}>
      <div style={{ fontSize: 15, color: C.text, fontWeight: 600, marginBottom: 8 }}>
        Nothing has happened yet — that is the correct reading on a fresh install.
      </div>
      <div style={{ fontSize: 13, color: C.textSub, lineHeight: 1.6, maxWidth: 460, margin: '0 auto 20px' }}>
        Zenux records something only when your agent actually touches a credential.
        Keep working and events appear here as they happen.
      </div>
      <div style={{ fontSize: 12.5, color: C.textSub, marginBottom: 9 }}>
        Don&rsquo;t want to wait? Prove it right now:
      </div>
      <code style={{
        display: 'inline-block', fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
        fontSize: 13.5, color: C.green, background: '#22c55e12', border: '1px solid #22c55e33',
        borderRadius: 8, padding: '9px 16px',
      }}>zenux verify</code>
      <div style={{ fontSize: 12, color: C.textSub, lineHeight: 1.55, maxWidth: 460, margin: '12px auto 0' }}>
        It mints a credential only that run knows, pushes it through the hook that is actually
        wired, and checks the file bytes, the vault and both egress directions. Every check it
        runs shows up in this feed.
      </div>
    </div>
  )
}

export function ActivityRow({ ev, isNew, now, onOpen }: {
  ev: ZnxrEvent
  isNew: boolean
  now: number
  onOpen?: (ev: ZnxrEvent) => void
}) {
  const m = getEventMeta(ev)
  const clickable = !!onOpen
  const where = whereCaught(ev)

  const base: CSSProperties = {
    width: '100%', textAlign: 'left', border: 'none',
    borderBottom: `1px solid ${C.border}`,
    background: isNew ? `${m.color}0f` : 'transparent',
    transition: 'background 0.9s ease',
    padding: '13px 20px',
    display: 'flex', alignItems: 'flex-start', gap: 13,
    cursor: clickable ? 'pointer' : 'default',
    color: 'inherit', font: 'inherit',
  }

  const content = (
    <>
      <span aria-hidden style={{
        width: 6, height: 6, borderRadius: '50%', marginTop: 6, flexShrink: 0,
        background: m.color,
        boxShadow: isNew ? `0 0 9px ${m.color}` : 'none',
        transition: 'box-shadow 0.9s ease',
      }} />
      <span style={{ flex: 1, minWidth: 0 }}>
        <span style={{ display: 'block', fontSize: 13, color: C.text, fontWeight: 500, fontFamily: 'system-ui' }}>
          {m.title(ev)}
        </span>
        {where && (
          <span style={{ display: 'block', fontSize: 11.5, color: C.textSub, fontFamily: 'system-ui', marginTop: 3 }}>
            {where}
          </span>
        )}
        {ev.token && (
          <span style={{
            display: 'inline-block', marginTop: 6,
            fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace', fontSize: 11.5,
            color: C.green, background: '#22c55e10', border: '1px solid #22c55e26',
            borderRadius: 6, padding: '2px 7px', overflowWrap: 'anywhere',
          }}>{ev.token}</span>
        )}
      </span>
      <span style={{ fontSize: 10.5, color: C.textSub, fontFamily: 'system-ui', flexShrink: 0, marginTop: 2 }}>
        {timeAgo(ev.ts, now)}
      </span>
    </>
  )

  // A real <button> when it opens something, so Tab reaches it and Enter/Space activate it —
  // a div with onClick is invisible to a keyboard and to a screen reader.
  return clickable
    ? <button type="button" className={isNew ? 'row-new' : ''} onClick={() => onOpen!(ev)}
        aria-label={`${m.title(ev)} — open details`} style={base}>{content}</button>
    : <div className={isNew ? 'row-new' : ''} style={{ ...base, cursor: 'default' }}>{content}</div>
}

export function LiveActivity({ events, newIds, connected, now, onOpen }: {
  events: ZnxrEvent[]
  newIds: Set<string>
  connected: boolean
  now: number
  onOpen: (ev: ZnxrEvent) => void
}) {
  return (
    <section
      aria-label="Live activity"
      style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: 12, overflow: 'hidden' }}
    >
      <header style={{
        padding: '15px 20px 13px', borderBottom: `1px solid ${C.border}`,
        display: 'flex', alignItems: 'center', gap: 9,
      }}>
        <span className={connected ? 'live-dot' : ''} aria-hidden style={{
          width: 6, height: 6, borderRadius: '50%',
          background: connected ? C.green : C.red,
          boxShadow: connected ? `0 0 6px ${C.green}60` : 'none',
        }} />
        <h2 style={{ fontSize: 12.5, fontWeight: 600, color: C.text, fontFamily: 'system-ui', margin: 0 }}>
          Live Activity
        </h2>
        <span style={{ marginLeft: 'auto', fontSize: 11, color: C.textSub, fontFamily: 'system-ui' }}>
          {connected ? 'streaming' : 'not connected'}
        </span>
      </header>

      {events.length === 0
        ? <EmptyFeed />
        : (
          <div role="list">
            {events.map(ev => (
              <div role="listitem" key={ev.id}>
                <ActivityRow ev={ev} isNew={newIds.has(ev.id)} now={now} onOpen={onOpen} />
              </div>
            ))}
          </div>
        )}
    </section>
  )
}
