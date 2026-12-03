import { useEffect, useRef, type CSSProperties } from 'react'
import type { ZnxrEvent, VaultToken } from '../types'
import { getEventMeta } from '../eventMeta'
import { C } from '../theme'

function fullTime(ts: string) {
  return new Date(ts).toLocaleString('en-US', {
    month: 'short', day: 'numeric', year: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  })
}

const short = (s?: string, n = 8) => (s ? (s.length > n ? s.slice(0, n) + '…' : s) : undefined)

/** Which agent, and which of its sessions, produced this row. */
function sourceLabel(ev: ZnxrEvent): string {
  const surface = ev.surface === 'desktop' ? 'Claude Desktop' : ev.surface === 'cli' ? 'Claude Code' : 'Unknown client'
  return ev.session ? `${surface} · session ${short(ev.session, 8)}` : surface
}

function Row({ label, value, mono, dim }: { label: string; value: string; mono?: boolean; dim?: boolean }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16, fontSize: 12, fontFamily: 'system-ui' }}>
      <span style={{ color: C.textSub, flexShrink: 0 }}>{label}</span>
      <span style={{ color: dim ? C.textSub : C.text, fontFamily: mono ? 'monospace' : 'system-ui', textAlign: 'right', overflowWrap: 'anywhere' }}>{value}</span>
    </div>
  )
}

function SectionLabel({ children, note }: { children: string; note?: string }) {
  return (
    <div style={{ marginBottom: 12 }}>
      <div style={{ fontSize: 10, fontWeight: 700, letterSpacing: 1.2, color: C.textSub, textTransform: 'uppercase', fontFamily: 'system-ui' }}>{children}</div>
      {note && <div style={{ fontSize: 11.5, color: C.textSub, fontFamily: 'system-ui', lineHeight: 1.5, marginTop: 6 }}>{note}</div>}
    </div>
  )
}

// The before → after that proves the swap happened: the real key (masked) Claude
// was about to use, replaced by the token it actually got.
function SwapBlock({ preview, length, token }: { preview: string; length?: number; token: string }) {
  const chip = (color: string, strike?: boolean): CSSProperties => ({
    fontFamily: 'monospace', fontSize: 12, color, background: `${color}14`,
    border: `1px solid ${color}30`, borderRadius: 7, padding: '7px 10px',
    overflowWrap: 'anywhere', textDecoration: strike ? 'line-through' : 'none',
  })
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
      <div style={chip(C.red, true)}>
        {preview}{length ? `  ·  ${length} chars` : ''}
      </div>
      <div style={{ color: C.textSub, fontSize: 11, fontFamily: 'system-ui', paddingLeft: 2 }}>↓ replaced before Claude ran it</div>
      <div style={chip(C.green)}>{token}</div>
    </div>
  )
}

export function TokenDetail({ info, history, onClose, event, proxyUp, deliveryMs }: {
  info: VaultToken
  history: ZnxrEvent[]
  onClose: () => void
  /** The row that was clicked, when the caller has one. Its own facts are shown first. */
  event?: ZnxrEvent
  /** Real `/api/status.proxy`. Undefined means the caller does not know, which is not "off". */
  proxyUp?: boolean
  /** ms between the hook writing this event and this page receiving it. Live arrivals only. */
  deliveryMs?: number
}) {
  const sorted = [...history].sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime())
  const closeRef = useRef<HTMLButtonElement>(null)

  // A modal that only closes by clicking outside it is unusable from a keyboard. Escape closes,
  // focus moves to the close button on open and returns to whatever had it when the dialog goes
  // away — the minimum that makes this reachable without a mouse.
  useEffect(() => {
    const previouslyFocused = document.activeElement as HTMLElement | null
    closeRef.current?.focus()
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.stopPropagation(); onClose() } }
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('keydown', onKey)
      previouslyFocused?.focus?.()
    }
  }, [onClose])

  // Prefer evidence stored on the vault entry; fall back to the first INTERCEPTED
  // event (older tokens predate vault-side capture).
  const firstIntercept = [...history].reverse().find(e => e.event === 'INTERCEPTED')
  const preview = info.preview ?? firstIntercept?.preview
  const secretLength = info.secretLength ?? firstIntercept?.secretLength
  const caughtVia = info.caughtVia ?? firstIntercept?.tool
  const field = info.field ?? firstIntercept?.field
  const project = info.project ?? firstIntercept?.project
  const session = firstIntercept?.session
  const surface = firstIntercept?.surface
  const hasEvidence = Boolean(preview || caughtVia)

  return (
    <div onClick={onClose} style={{
      position: 'fixed', inset: 0, background: '#000000cc',
      display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 200, padding: 20,
    }}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label={`${info.type} details`}
        onClick={e => e.stopPropagation()}
        style={{
          background: C.surface, border: `1px solid ${C.borderStrong}`,
          borderRadius: 14, width: 540, maxWidth: '100%', maxHeight: '86vh',
          display: 'flex', flexDirection: 'column', boxShadow: '0 32px 80px #00000090',
        }}>
        {/* Header */}
        <div style={{ padding: '20px 24px', borderBottom: `1px solid ${C.border}`, flexShrink: 0 }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 4 }}>
            <span style={{ fontSize: 15, fontWeight: 600, color: C.text, fontFamily: 'system-ui' }}>{info.type}</span>
            <button ref={closeRef} onClick={onClose} aria-label="Close details" style={{
              border: 'none', background: 'none', color: C.textSub, cursor: 'pointer', fontSize: 16, padding: 0, lineHeight: 1,
            }}>×</button>
          </div>
          <span style={{ fontFamily: 'monospace', fontSize: 11, color: C.textMuted }}>{info.token}</span>
        </div>

        <div style={{ overflowY: 'auto', flex: 1 }}>
          {/* THIS EVENT — the row that was clicked, before the token's whole history */}
          {event && (
            <div style={{ padding: '18px 24px', borderBottom: `1px solid ${C.border}` }}>
              <SectionLabel>This event</SectionLabel>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
                <Row label="Credential type" value={event.secretType ?? info.type} />
                <Row label="Source" value={sourceLabel(event)} />
                <Row label="Action" value={[event.tool, event.field].filter(Boolean).join(' · ') || '—'} mono />
                <Row label="Result" value={getEventMeta(event).title(event)} />
                {event.token && <Row label="Token" value={event.token} mono />}
                {event.targetPath && <Row label="File path" value={event.targetPath} mono />}
                {event.project && <Row label="Project" value={event.project} mono />}
                {event.session && <Row label="Session" value={event.session} mono />}
                <Row label="Recorded" value={fullTime(event.ts)} />
                {/* Deliberately NOT called "protection latency": 0.3.0's hooks do not time
                    themselves, so the only number this page can honestly state is how long the
                    row took to travel from the hook's write to this browser. Labelled as that. */}
                {typeof deliveryMs === 'number' && (
                  <Row label="Reached this page" value={`${deliveryMs} ms after the hook recorded it`} dim />
                )}
              </div>
            </div>
          )}

          {/* INTERCEPTION — what was actually caught */}
          <div style={{ padding: '18px 24px', borderBottom: `1px solid ${C.border}` }}>
            <SectionLabel note="The covered tool action was rewritten to use this token before execution. The plaintext is AES-256-GCM in the local vault; pre-hook transcripts and unsupported paths are separate documented boundaries.">
              Interception
            </SectionLabel>

            {hasEvidence ? (
              <>
                {preview && (
                  <div style={{ marginBottom: 14 }}>
                    <SwapBlock preview={preview} length={secretLength} token={info.token} />
                  </div>
                )}
                <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
                  <Row label="Caught in" value={[caughtVia, field].filter(Boolean).join(' · ') || '—'} mono />
                  {project && <Row label="Project" value={project} mono />}
                  {session && <Row label="Session" value={short(session, 12)!} mono />}
                  <Row label="Surface" value={surface === 'desktop' ? 'Claude Desktop' : 'Claude Code (CLI)'} />
                  <Row label="When" value={fullTime(info.created)} />
                  <Row label="Vault" value="AES-256-GCM · local only" />
                </div>
              </>
            ) : (
              <div style={{ color: C.textSub, fontSize: 12.5, fontFamily: 'system-ui', lineHeight: 1.5 }}>
                Caught {fullTime(info.created)} via {caughtVia ?? 'a tool call'}. Detail capture (masked value, project, session) was added later, so this older token shows only the timeline below.
              </div>
            )}
          </div>

          {/* EGRESS — the proxy's REAL state, not a guess derived from the binding.
              This section used to read "It is not enabled yet", left over from before #3
              shipped, and it decided that from `info.allowedHost` — which says what the token
              is bound TO, not whether the proxy is running. On a normal 0.3.0 install with the
              proxy listening, an unbound token therefore claimed the whole egress feature was
              missing. `proxyUp` is /api/status.proxy; undefined means the caller does not know,
              which is a third state and not the same as off. */}
          <div style={{ padding: '18px 24px', borderBottom: `1px solid ${C.border}` }}>
            <SectionLabel note={
              proxyUp === undefined
                ? 'The egress proxy resolves a token back to the real credential, and only at the host that token is bound to. This page could not read its current state.'
                : proxyUp
                  ? 'The egress proxy is listening on 127.0.0.1:14322. It resolves this token to the real credential only at the bound host, and leaves it inert everywhere else.'
                  : 'The egress proxy is not listening, so this token will not resolve: a request carrying it goes out with the ZNXR string and fails to authenticate. The credential is still withheld.'
            }>
              Egress (network use)
            </SectionLabel>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
              <Row
                label="Egress proxy"
                value={proxyUp === undefined ? 'Unknown' : proxyUp ? 'Listening on 127.0.0.1:14322' : 'Not listening'}
                dim={proxyUp !== true}
              />
              <Row label="Bound host" value={info.allowedHost ?? 'Not bound yet'} mono dim={!info.allowedHost} />
              <Row label="Resolved at egress" value={`${info.useCount} time${info.useCount === 1 ? '' : 's'}`} dim={info.useCount === 0} />
              <Row label="Last egress" value={info.lastUsed ? fullTime(info.lastUsed) : 'Never'} dim={!info.lastUsed} />
            </div>
          </div>

          {/* TIMELINE — every recorded event for this token */}
          <div style={{ padding: '18px 24px' }}>
            <SectionLabel>Event timeline</SectionLabel>
            {sorted.length === 0 ? (
              <div style={{ color: C.textSub, fontSize: 13, fontFamily: 'system-ui' }}>
                No recorded events for this token yet.
              </div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                {sorted.map(ev => {
                  const m = getEventMeta(ev)
                  const metaLine = [
                    fullTime(ev.ts),
                    ev.session ? `session ${short(ev.session)}` : null,
                    ev.project || null,
                    ev.host || null,
                  ].filter(Boolean).join(' · ')
                  return (
                    <div key={ev.id} style={{ display: 'flex', gap: 12 }}>
                      <div style={{ width: 6, height: 6, borderRadius: '50%', marginTop: 5, flexShrink: 0, background: m.color }} />
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div style={{ fontSize: 13, color: C.text, fontWeight: 500, fontFamily: 'system-ui', marginBottom: 2 }}>
                          {m.title(ev)}
                        </div>
                        <div style={{ fontSize: 12, color: C.textSub, fontFamily: 'system-ui', lineHeight: 1.5 }}>
                          {m.detail(ev)}
                        </div>
                        <div style={{ fontSize: 11, color: C.textMuted, fontFamily: 'system-ui', marginTop: 5 }}>
                          {metaLine}
                        </div>
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
