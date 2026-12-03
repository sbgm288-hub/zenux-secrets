import { useEffect, useState } from 'react'
import type { VaultToken, ZnxrEvent } from '../types'
import { TokenDetail } from '../components/TokenDetail'
import { C } from '../theme'

import { apiFetch, IS_CLOUD } from '../daemon'

// #419: was `String(r.id ?? Math.random())`. Every row the daemon returns has an id, so this
// only fires for a malformed or partial JSONL line — but when it did, the key changed on every
// render and React remounted the row instead of updating it. Derive it from the row's own
// fields plus its position, so the same row always produces the same key.
const rowId = (r: Record<string, unknown>, i: number) =>
  r.id != null ? String(r.id) : `x-${String(r.ts ?? '')}-${String(r.event ?? '')}-${String(r.token ?? '')}-${i}`

function timeAgo(ts: string | null): string {
  if (!ts) return 'Never'
  const diff = Date.now() - new Date(ts).getTime()
  if (diff < 60000) return 'Just now'
  if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`
  if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`
  return `${Math.floor(diff / 86400000)}d ago`
}

const PROVIDER_ICONS: Record<string, string> = {
  'anthropic.com': 'An', 'openai.com': 'Oa', 'github.com': 'Gh',
  'stripe.com': 'St', 'amazonaws.com': 'Aw', 'googleapis.com': 'Gc',
  'slack.com': 'Sl', 'vercel.com': 'Vc', 'cloudflare.com': 'Cf',
}

function ProviderBadge({ host }: { host: string | null }) {
  const label = host ? (PROVIDER_ICONS[Object.keys(PROVIDER_ICONS).find(k => host.includes(k)) ?? ''] ?? host.slice(0, 2).toUpperCase()) : '??'
  return (
    <div style={{
      width: 36, height: 36, borderRadius: 9, flexShrink: 0,
      background: C.surfaceHigh, border: `1px solid ${C.border}`,
      display: 'flex', alignItems: 'center', justifyContent: 'center',
      fontSize: 10, fontWeight: 700, color: C.textSub, fontFamily: 'monospace', letterSpacing: 0.5,
    }}>{label}</div>
  )
}

function RotateModal({ token, onClose }: { token: VaultToken; onClose: () => void }) {
  // #211: rotation used to be a field in this modal that POSTed to /api/vault/rotate. That
  // route replaced the credential behind any token on a bare, unaudited POST — and its two
  // guards (peer-UID, Host/Origin) were built to stop a different local user and a hostile
  // website, not the agent, which runs as you on this machine and satisfies both trivially.
  //
  // Nothing over loopback can tell the agent apart from you, so a browser field could not be
  // made safe: any nonce the daemon handed this page it would hand a curl. Rotation moved to
  // `zenux rotate`, which gates on a TTY — the one thing a Bash tool call does not have.
  return (
    <div style={{
      position: 'fixed', inset: 0, background: '#000000cc',
      display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 201,
    }} onClick={onClose}>
      <div onClick={e => e.stopPropagation()} style={{
        background: C.surface, border: `1px solid ${C.borderStrong}`,
        borderRadius: 14, padding: 28, width: 520, boxShadow: '0 32px 80px #00000090',
      }}>
        <div style={{ fontSize: 15, fontWeight: 600, color: C.text, fontFamily: 'system-ui', marginBottom: 4 }}>Rotate key</div>
        <div style={{ fontSize: 12, color: C.textSub, fontFamily: 'system-ui', marginBottom: 18 }}>
          {token.type} · <span style={{ fontFamily: 'monospace', color: C.textMuted }}>{token.token}</span>
        </div>

        <div style={{ fontSize: 13, color: C.textSub, fontFamily: 'system-ui', lineHeight: 1.6, marginBottom: 16 }}>
          Rotation runs from your terminal, not from this page. It replaces the credential behind a
          token that is already written into your files — silently, with no way back to the old
          value — so it needs a human at a keyboard. Your agent shares this machine and this uid;
          nothing the browser could prove here, a shell command could not also fake.
        </div>

        <div style={{
          fontFamily: 'ui-monospace, monospace', fontSize: 13, color: C.text,
          background: C.surfaceHigh, border: `1px solid ${C.border}`, borderRadius: 8,
          padding: '12px 14px', marginBottom: 16, userSelect: 'all',
        }}>
          zenux rotate {token.token}
        </div>

        <div style={{ fontSize: 12, color: C.textMuted, fontFamily: 'system-ui', marginBottom: 20 }}>
          It shows you the current masked value, asks for the new one without echoing it, and
          records a ROTATED event with both previews. Refused attempts are recorded too.
        </div>

        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
          <button onClick={onClose} style={{
            padding: '9px 18px', borderRadius: 8, border: `1px solid ${C.border}`,
            background: C.surfaceHigh, color: C.text, fontSize: 13, cursor: 'pointer', fontFamily: 'system-ui',
          }}>Close</button>
        </div>
      </div>
    </div>
  )
}


export function Vault() {
  const [tokens, setTokens] = useState<VaultToken[]>([])
  const [history, setHistory] = useState<ZnxrEvent[]>([])
  const [loading, setLoading] = useState(true)
  const [rotating, setRotating] = useState<VaultToken | null>(null)
  const [viewing, setViewing] = useState<VaultToken | null>(null)
  const [loadError, setLoadError] = useState('')

  async function load() {
    try {
      const [vaultRes, auditRes] = await Promise.all([
        apiFetch('/api/vault'),
        apiFetch('/api/audit?limit=500'),
      ])
      if (!vaultRes.ok || !auditRes.ok) throw new Error('Vault metadata API unavailable')
      setTokens(await vaultRes.json())
      const rows: Record<string, unknown>[] = await auditRes.json()
      const str = (v: unknown) => (v == null ? undefined : String(v))
      setHistory(rows.map((r, i) => ({
        id:           rowId(r, i),
        ts:           String(r.ts ?? ''),
        event:        String(r.event ?? ''),
        tool:         str(r.tool),
        secretType:   str(r.secretType),
        token:        str(r.token),
        meta:         str(r.meta),
        preview:      str(r.preview),
        secretLength: typeof r.secretLength === 'number' ? r.secretLength : undefined,
        field:        str(r.field),
        project:      str(r.project),
        session:      str(r.session),
        surface:      str(r.surface),
        host:         str(r.host),
      })))
    } catch (error) {
      setHistory([])
      setTokens([])
      setLoadError((error as Error).message)
    }
    setLoading(false)
  }

  useEffect(() => { load() }, [])

  return (
    <div style={{ flex: 1, overflowY: 'auto', background: C.bg }}>
      {rotating && <RotateModal token={rotating} onClose={() => setRotating(null)} />}
      {viewing && (
        <TokenDetail
          info={viewing}
          history={history.filter(e => e.token === viewing.token)}
          onClose={() => setViewing(null)}
        />
      )}

      <div style={{ maxWidth: 900, margin: '0 auto', padding: '36px 40px 60px' }}>
      <div style={{ marginBottom: 28 }}>
        <h1 style={{ fontSize: 20, fontWeight: 600, color: C.text, fontFamily: 'system-ui', letterSpacing: -0.3, marginBottom: 5 }}>Vault</h1>
        <p style={{ color: C.textSub, fontSize: 13, fontFamily: 'system-ui', lineHeight: 1.5 }}>
          {IS_CLOUD
            ? 'Pseudonymous secret references reported by your authenticated devices. Plaintext, masked previews, file paths, projects, and session identifiers remain on the device.'
            : 'Every secret your agents have touched. Each one encrypted on your machine — never sent anywhere. Click any row for its full history.'}
        </p>
        {loadError && <p style={{ color: C.red, fontSize: 11, fontFamily: 'system-ui', marginTop: 8 }}>{loadError}. No generated tokens were substituted.</p>}
      </div>

      {loading ? (
        <div style={{ color: C.textSub, fontFamily: 'system-ui', fontSize: 13 }}>Loading…</div>
      ) : tokens.length === 0 ? (
        <div style={{ textAlign: 'center', padding: '80px 0' }}>
          <div style={{ fontSize: 28, marginBottom: 12, opacity: 0.25, color: C.text }}>◈</div>
          <div style={{ fontFamily: 'system-ui', fontSize: 13, color: C.textSub }}>
            No secrets yet. They appear as your agents use credentials.
          </div>
        </div>
      ) : (
        <div style={{
          background: C.surface, border: `1px solid ${C.border}`,
          borderRadius: 12, overflow: 'hidden',
        }}>
          {tokens.map((t, i) => (
            <div
              key={t.token}
              onClick={() => setViewing(t)}
              style={{
                display: 'flex', alignItems: 'center', gap: 14,
                padding: '14px 20px', cursor: 'pointer',
                borderBottom: i < tokens.length - 1 ? `1px solid ${C.border}` : 'none',
                transition: 'background 0.12s',
              }}
              onMouseEnter={e => { e.currentTarget.style.background = C.surfaceHigh }}
              onMouseLeave={e => { e.currentTarget.style.background = 'transparent' }}
            >
              <ProviderBadge host={t.allowedHost} />

              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
                  <span style={{ color: C.text, fontSize: 13, fontWeight: 500, fontFamily: 'system-ui' }}>{t.type}</span>
                  {t.allowedHost && (
                    <span style={{
                      fontSize: 10, color: C.textSub, fontFamily: 'system-ui',
                      background: C.surfaceHigh, padding: '1px 7px', borderRadius: 4, border: `1px solid ${C.border}`,
                    }}>{t.allowedHost}</span>
                  )}
                  {t.identity && (
                    <span style={{
                      fontSize: 10, color: C.accent, fontFamily: 'system-ui',
                      background: `${C.accent}14`, padding: '1px 7px', borderRadius: 4, border: `1px solid ${C.accent}28`,
                    }}>{t.identity}</span>
                  )}
                </div>
                <div style={{ display: 'flex', gap: 14, alignItems: 'center' }}>
                  <span style={{ color: C.textMuted, fontSize: 11, fontFamily: 'monospace' }}>{t.token}</span>
                  <span style={{ color: C.textSub, fontSize: 11, fontFamily: 'system-ui' }}>
                    Used {t.useCount}× · last {timeAgo(t.lastUsed)}
                  </span>
                </div>
              </div>

              {!IS_CLOUD && <button
                onClick={e => { e.stopPropagation(); setRotating(t) }}
                style={{
                  padding: '6px 14px', borderRadius: 7, border: `1px solid ${C.border}`,
                  background: 'transparent', color: C.textSub, cursor: 'pointer',
                  fontSize: 12, fontFamily: 'system-ui', flexShrink: 0, transition: 'all 0.12s',
                }}
                onMouseEnter={e => { const el = e.currentTarget; el.style.borderColor = C.accent; el.style.color = C.accent }}
                onMouseLeave={e => { const el = e.currentTarget; el.style.borderColor = C.border; el.style.color = C.textSub }}
              >
                Rotate key
              </button>}
            </div>
          ))}
        </div>
      )}
      </div>
    </div>
  )
}
