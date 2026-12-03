import { useEffect, useRef, useState, useCallback, type FormEvent } from 'react'
import type { ZnxrEvent, Page, SystemStatus } from './types'
import { Nav } from './components/Nav'
import { Dashboard } from './pages/Dashboard'
import { Activity } from './pages/Activity'
import { Vault } from './pages/Vault'
import { Setup } from './pages/Setup'
import { apiFetch, IS_CLOUD, WS_URL } from './daemon'
import { C } from './theme'

const MAX_EVENTS = 300
const CLOUD_POLL_MS = 2000

function CloudLogin({ error, onSubmit }: { error: string; onSubmit: (key: string) => Promise<void> }) {
  const [key, setKey] = useState('')
  const [busy, setBusy] = useState(false)
  async function submit(event: FormEvent) {
    event.preventDefault()
    if (key.trim().length < 32 || busy) return
    setBusy(true)
    try {
      await onSubmit(key.trim())
      setKey('')
    } finally { setBusy(false) }
  }
  return (
    <div style={{ minHeight: '100vh', background: C.bg, color: C.text, display: 'grid', placeItems: 'center', fontFamily: 'system-ui' }}>
      <form onSubmit={submit} style={{ width: 'min(430px, calc(100vw - 40px))', background: C.surface, border: `1px solid ${C.border}`, borderRadius: 16, padding: 32 }}>
        <div style={{ letterSpacing: 2, fontSize: 13, fontWeight: 700, marginBottom: 24 }}>ZENUX</div>
        <h1 style={{ fontSize: 22, marginBottom: 8 }}>Cloud dashboard</h1>
        <p style={{ color: C.textSub, fontSize: 13, lineHeight: 1.6, marginBottom: 22 }}>
          Enter your separate dashboard access key. This page never falls back to generated events: anything shown after sign-in was reported by an authenticated Zenux device.
        </p>
        <input
          autoFocus
          type="password"
          autoComplete="off"
          value={key}
          onChange={event => setKey(event.target.value)}
          placeholder="Dashboard access key"
          style={{ width: '100%', background: C.bg, color: C.text, border: `1px solid ${C.borderStrong}`, borderRadius: 9, padding: '12px 14px', outline: 'none', marginBottom: 12 }}
        />
        {error && <div style={{ color: C.red, fontSize: 12, marginBottom: 12 }}>{error}</div>}
        <button type="submit" disabled={key.trim().length < 32 || busy} style={{ width: '100%', border: 0, borderRadius: 9, padding: 12, background: C.accent, color: 'white', fontWeight: 600, cursor: 'pointer', opacity: key.trim().length < 32 || busy ? 0.5 : 1 }}>
          {busy ? 'Signing in…' : 'View real events'}
        </button>
        <p style={{ color: C.textMuted, fontSize: 11, lineHeight: 1.5, marginTop: 14 }}>
          The key is exchanged once for a short-lived HttpOnly session and is not stored by this page. Ingest credentials are separate and are never accepted here.
        </p>
      </form>
    </div>
  )
}

export default function App() {
  const [page, setPage] = useState<Page>('dashboard')
  const [connected, setConnected] = useState(false)
  const [events, setEvents] = useState<ZnxrEvent[]>([])
  const [newIds, setNewIds] = useState<Set<string>>(new Set())
  // #409: how long each LIVE event took to travel from the hook writing it to this page
  // receiving it. Both timestamps come from the same machine's clock, so the difference is a
  // real number rather than a comparison across two hosts. History rows are excluded on
  // purpose — "delivered 4 hours after it happened" would be an artefact of when you opened
  // the page, not a property of the pipeline, and this is the one latency 0.3.0 can state
  // honestly (the hooks do not time themselves).
  const [deliveryMs, setDeliveryMs] = useState<Map<string, number>>(new Map())
  // Polled here rather than inside Dashboard so the sidebar's protection badge and the page's
  // status tile are reading the SAME response. Two independent pollers meant the two could sit
  // a poll apart and show different states side by side.
  const [status, setStatus] = useState<SystemStatus | null>(null)
  const [statusReachable, setStatusReachable] = useState(false)
  const [cloudAuth, setCloudAuth] = useState<'checking' | 'anonymous' | 'authenticated'>(IS_CLOUD ? 'checking' : 'authenticated')
  const [cloudError, setCloudError] = useState('')
  const [, setTick] = useState(0)
  const wsRef = useRef<WebSocket | null>(null)
  const reconnectTimer = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => {
    const timer = setInterval(() => setTick(value => value + 1), 10000)
    return () => clearInterval(timer)
  }, [])

  useEffect(() => {
    if (IS_CLOUD) return
    let stopped = false
    const poll = () => apiFetch('/api/status')
      .then(r => (r.ok ? r.json() : Promise.reject(new Error(String(r.status)))))
      .then((s: SystemStatus) => { if (!stopped) { setStatus(s); setStatusReachable(true) } })
      // Keep the last response on screen and mark it unreachable, rather than blanking it: one
      // dropped poll is not an outage, and clearing state made it look like one.
      .catch(() => { if (!stopped) setStatusReachable(false) })
    poll()
    const t = setInterval(poll, 5000)
    return () => { stopped = true; clearInterval(t) }
  }, [])

  useEffect(() => {
    if (!IS_CLOUD) return
    let stopped = false
    apiFetch('/api/session').then(async response => {
      if (stopped) return
      setCloudAuth(response.ok ? 'authenticated' : 'anonymous')
      if (response.status === 503) setCloudError('Cloud authentication is not configured yet.')
    }).catch(() => {
      if (!stopped) { setCloudAuth('anonymous'); setCloudError('Cloud authentication is unavailable.') }
    })
    return () => { stopped = true }
  }, [])

  function addEvent(event: ZnxrEvent) {
    const written = Date.parse(event.ts)
    if (Number.isFinite(written)) {
      const elapsed = Date.now() - written
      // A negative or absurd value means the clock moved, not that delivery was instant or
      // took a day. Record nothing rather than a number that would have to be explained.
      if (elapsed >= 0 && elapsed < 60_000) {
        setDeliveryMs(previous => {
          const next = new Map(previous)
          next.set(event.id, elapsed)
          // Bounded alongside the event list it annotates, so a long-lived tab does not grow a
          // map of ids whose events were dropped ages ago.
          if (next.size > MAX_EVENTS) {
            for (const k of next.keys()) { next.delete(k); if (next.size <= MAX_EVENTS) break }
          }
          return next
        })
      }
    }
    setEvents(previous => [event, ...previous].slice(0, MAX_EVENTS))
    setNewIds(previous => new Set(previous).add(event.id))
    setTimeout(() => setNewIds(previous => {
      const next = new Set(previous)
      next.delete(event.id)
      return next
    }), 1500)
  }

  const connectLocal = useCallback(() => {
    if (IS_CLOUD || wsRef.current?.readyState === WebSocket.OPEN) return
    const socket = new WebSocket(WS_URL)
    wsRef.current = socket
    socket.onopen = () => {
      setConnected(true)
      if (reconnectTimer.current) clearTimeout(reconnectTimer.current)
    }
    socket.onclose = () => {
      setConnected(false)
      reconnectTimer.current = setTimeout(connectLocal, 2000)
    }
    socket.onerror = () => socket.close()
    socket.onmessage = message => {
      try {
        const data = JSON.parse(message.data)
        if (Array.isArray(data)) {
          const history = (data as ZnxrEvent[]).slice(-MAX_EVENTS).reverse()
          setEvents(history)
          // A reconnect replays history. Those rows are not fresh arrivals, so drop every
          // measurement rather than let a stale one be shown against a replayed row.
          setDeliveryMs(new Map())
        } else addEvent(data as ZnxrEvent)
      } catch {}
    }
  }, [])

  useEffect(() => {
    if (IS_CLOUD) return
    connectLocal()
    return () => {
      if (reconnectTimer.current) clearTimeout(reconnectTimer.current)
      wsRef.current?.close()
    }
  }, [connectLocal])

  useEffect(() => {
    if (!IS_CLOUD || cloudAuth !== 'authenticated') return
    let stopped = false
    let timer: ReturnType<typeof setTimeout> | null = null
    const poll = async () => {
      try {
        const [auditResponse, statusResponse] = await Promise.all([
          apiFetch('/api/audit?limit=300'),
          apiFetch('/api/status'),
        ])
        if (auditResponse.status === 401 || statusResponse.status === 401) {
          setCloudAuth('anonymous')
          setCloudError('Your dashboard session expired or was revoked.')
          return
        }
        if (!auditResponse.ok || !statusResponse.ok) throw new Error('Cloud ingestion is not configured yet.')
        const history = await auditResponse.json() as ZnxrEvent[]
        const cloudStatus = await statusResponse.json() as SystemStatus & { connected?: boolean }
        if (stopped) return
        setEvents(history.slice(0, MAX_EVENTS))
        setStatus(cloudStatus)
        setStatusReachable(true)
        setConnected(cloudStatus.connected === true)
        setCloudError('')
      } catch (error) {
        if (!stopped) {
          setConnected(false)
          setCloudError((error as Error).message)
        }
      } finally {
        if (!stopped) timer = setTimeout(poll, CLOUD_POLL_MS)
      }
    }
    poll()
    return () => { stopped = true; if (timer) clearTimeout(timer) }
  }, [cloudAuth])

  if (IS_CLOUD && cloudAuth === 'checking') {
    return <div style={{ minHeight: '100vh', background: C.bg, color: C.textSub, display: 'grid', placeItems: 'center', fontFamily: 'system-ui' }}>Checking session…</div>
  }

  if (IS_CLOUD && cloudAuth === 'anonymous') {
    return <CloudLogin error={cloudError} onSubmit={async key => {
      const response = await apiFetch('/api/session', {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ key }),
      })
      if (!response.ok) {
        setCloudError(response.status === 401 ? 'That dashboard key was refused.' : 'Cloud authentication is not configured yet.')
        return
      }
      setCloudError('')
      setCloudAuth('authenticated')
    }} />
  }

  const logout = IS_CLOUD ? async () => {
    await apiFetch('/api/session', { method: 'DELETE' }).catch(() => {})
    setEvents([])
    setStatus(null)
    setStatusReachable(false)
    setConnected(false)
    setCloudAuth('anonymous')
  } : undefined

  return (
    <div style={{ display: 'flex', height: '100vh', background: '#07070b', color: '#e2e8f0' }}>
      <style>{`
        @keyframes glow { 0%,100%{opacity:1;} 50%{opacity:0.3;} }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        ::-webkit-scrollbar { width: 4px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: #1a1a24; border-radius: 2px; }
        input { box-sizing: border-box; }
      `}</style>

      <Nav current={page} onChange={setPage} connected={connected} status={status} onLogout={logout} />
      {page === 'dashboard' && (
        <Dashboard
          events={events}
          newIds={newIds}
          deliveryMs={deliveryMs}
          status={status}
          statusReachable={statusReachable}
          connected={connected}
          onConnect={() => setPage('setup')}
        />
      )}
      {page === 'activity' && <Activity />}
      {page === 'vault' && <Vault />}
      {page === 'setup' && <Setup />}
    </div>
  )
}
