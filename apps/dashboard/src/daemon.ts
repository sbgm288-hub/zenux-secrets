// Where the dashboard talks to its daemon.
//
// The dashboard is served BY the local daemon over plain HTTP — reachable at localhost,
// 127.0.0.1, or ANY branded hostname that resolves to 127.0.0.1 on the user's machine
// (e.g. http://app.zenux.localhost:14323). The hosted Vercel dashboard uses its same-origin
// authenticated API. Protocol cleanly separates the two:
//   http:  -> a real local daemon is serving this page  -> talk to it SAME-ORIGIN
//   https: -> authenticated cloud event API              -> real metadata only
// Same-origin API/WS is what lets the dashboard work under ANY hostname the daemon serves,
// not just the literal "localhost" — so clients can open it at a friendly domain and still
// see their real, live data instead of demo mode.
const hasLoc = typeof location !== 'undefined'

// HTTPS is the hosted dashboard. It must show only authenticated cloud events; demo data
// belongs on the separately-labelled demo site and is never a dashboard fallback.
export const IS_CLOUD = hasLoc && location.protocol === 'https:'
export const IS_LOCAL = !IS_CLOUD

// Same-origin. '' => fetch(`${API}/api/…`) resolves against whichever host loaded the page,
// so the API is reached at the exact host:port the user opened (no cross-origin, no CORS).
export const API = ''

// Same-origin WebSocket for the local daemon. The cloud path currently uses authenticated
// two-second polling because durable realtime state lives in Redis, not a Vercel instance.
export const WS_URL = hasLoc ? `${IS_CLOUD ? 'wss' : 'ws'}://${location.host}/ws` : ''

export function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  return fetch(`${API}${path}`, { ...init, credentials: 'same-origin' })
}
