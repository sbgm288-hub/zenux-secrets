import type { Page, SystemStatus } from '../types'
import { C } from '../theme'

const ITEMS: { id: Page; label: string; sub?: string }[] = [
  { id: 'dashboard', label: 'Live Activity', sub: 'Protection events, live' },
  { id: 'activity',  label: 'Activity',   sub: 'Full audit log'       },
  { id: 'vault',     label: 'Vault',      sub: 'Your secrets'         },
  { id: 'setup',     label: 'Connect',    sub: 'Pair this session'    },
]

/**
 * The badge under the wordmark answers "am I protected", and it used to answer "is my
 * WebSocket open" — which is a different question with the same two colours. A daemon can be
 * connected and reporting DEGRADED; the old badge said "Protected" throughout (#409).
 *
 * `status.protection` is the daemon's own verdict, from the same ladder `zenux status` prints,
 * so this badge and that command cannot disagree. An older daemon sends no verdict, and that
 * gets its own wording rather than being rounded to either answer.
 */
function badge(connected: boolean, status: SystemStatus | null): { label: string; color: string } {
  if (!connected) return { label: 'Offline', color: C.red }
  const state = status?.protection?.state
  if (state === 'PROTECTED') return { label: 'Protected', color: C.green }
  if (state === 'DEGRADED') return { label: 'Degraded', color: C.yellow }
  if (state === 'NOT PROTECTED') return { label: 'Not protected', color: C.red }
  return { label: 'Connected', color: C.textSub }
}

export function Nav({ current, onChange, connected, status, onLogout }: {
  current: Page
  onChange: (p: Page) => void
  connected: boolean
  status?: SystemStatus | null
  onLogout?: () => void
}) {
  const state = badge(connected, status ?? null)
  return (
    <nav style={{
      width: 200, flexShrink: 0,
      background: C.bg,
      borderRight: `1px solid ${C.border}`,
      display: 'flex', flexDirection: 'column',
      padding: '28px 12px 24px',
    }}>
      <style>{`
        @keyframes breathe { 0%,100%{ opacity:1; } 50%{ opacity:0.3; } }
        .breath { animation: breathe 2.4s ease-in-out infinite; }
        .nav-btn:hover { background: ${C.surfaceHigh} !important; color: ${C.text} !important; }
      `}</style>

      {/* Brand */}
      <div style={{ padding: '0 10px 32px' }}>
        <div style={{ fontSize: 14, fontWeight: 700, color: C.text, fontFamily: 'system-ui', letterSpacing: 2, marginBottom: 10 }}>
          ZENUX
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
          <div className={connected ? 'breath' : ''} aria-hidden style={{
            width: 6, height: 6, borderRadius: '50%',
            background: state.color,
            boxShadow: connected ? `0 0 5px ${state.color}` : 'none',
          }} />
          <span style={{ fontSize: 11, color: state.color, fontFamily: 'system-ui' }}>
            {state.label}
          </span>
        </div>
      </div>

      {/* Nav */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
        {ITEMS.map(item => {
          const active = current === item.id
          return (
            <button
              key={item.id}
              className="nav-btn"
              onClick={() => onChange(item.id)}
              style={{
                display: 'flex', flexDirection: 'column', alignItems: 'flex-start',
                padding: '9px 12px', borderRadius: 8, border: 'none',
                background: active ? C.surfaceHigh : 'transparent',
                color: active ? C.text : C.textSub,
                cursor: 'pointer', textAlign: 'left', width: '100%',
                borderLeft: `2px solid ${active ? C.accent : 'transparent'}`,
                transition: 'all 0.12s',
                gap: 2,
              }}
            >
              <span style={{ fontSize: 13, fontFamily: 'system-ui', fontWeight: active ? 500 : 400 }}>
                {item.label}
              </span>
              {item.sub && (
                <span style={{ fontSize: 10, color: active ? C.textSub : C.textMuted, fontFamily: 'system-ui' }}>
                  {item.sub}
                </span>
              )}
            </button>
          )
        })}
      </div>
      {onLogout && (
        <button className="nav-btn" onClick={onLogout} style={{
          marginTop: 'auto', padding: '9px 12px', borderRadius: 8,
          border: `1px solid ${C.border}`, background: 'transparent', color: C.textSub,
          cursor: 'pointer', textAlign: 'left', fontSize: 12, fontFamily: 'system-ui',
        }}>Sign out</button>
      )}
    </nav>
  )
}
