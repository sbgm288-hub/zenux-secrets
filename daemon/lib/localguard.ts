// Is this HTTP/WS request actually coming from the local machine's own dashboard?
//
// The daemon binds 127.0.0.1, but that is NOT enough: a website the user visits can
// reach it via DNS rebinding (evil.com re-resolved to 127.0.0.1 makes the fetch
// same-origin to evil.com:14323) and, without a Host check, read the vault metadata and
// audit log. So we allow a request ONLY when its Host (and Origin, if present) is a local
// address — IPv4 or IPv6 loopback only. Hostname aliases are intentionally not accepted:
// a NAME is resolvable, a literal loopback address is not, so `localhost` and `*.localhost`
// are exactly the shapes an attacker can influence. `0.0.0.0` was never a loopback address
// and had no business here either. Narrowed to match the shipped 0.2.4 build (#305).
// A rebound attacker sends Host: evil.com and is rejected; a same-origin dashboard sends a
// local Host and passes. This is the standard defense for a loopback-bound local service.

const LOCAL_EXACT = new Set(['127.0.0.1', '::1', '[::1]'])

// Host header of a real request is "host" or "host:port" (or "[::1]:port" for IPv6).
export function hostnameOf(hostHeader?: string): string {
  if (!hostHeader) return ''
  const h = hostHeader.trim()
  if (h.startsWith('[')) return h.slice(0, h.indexOf(']') + 1).toLowerCase()  // keep [::1]
  return h.split(':')[0].toLowerCase()
}

export function isLocalName(hostHeader?: string): boolean {
  const h = hostnameOf(hostHeader)
  if (!h) return false
  return LOCAL_EXACT.has(h)
}

// A request is local iff its Host is a local name AND, when an Origin is present, that
// Origin's host is also local. Origin is absent on same-origin GETs and on the WS handshake
// from a same-origin page; a cross-site page always sends a foreign Origin.
export function isLocalRequest(hostHeader?: string, originHeader?: string): boolean {
  if (!isLocalName(hostHeader)) return false
  if (originHeader) {
    try { return isLocalName(new URL(originHeader).host) } catch { return false }
  }
  return true
}
