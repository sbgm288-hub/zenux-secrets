// Who is on the other end of a loopback TCP connection to the proxy?
//
// The egress proxy binds 127.0.0.1, which is shared by every local user. Without a
// peer check, another user on a shared host can POST a ZNXR_ token to the proxy and
// have it resolved to the real secret (#64/#51). TCP sockets have no SO_PEERCRED, but
// on Linux the kernel records the owning uid of every socket in /proc/net/tcp{,6}: we
// look up the CLIENT socket (its local port == our peer port, its remote port == our
// local port) and read its uid column.
//
// Best-effort by design: if we can't determine the peer (non-Linux, /proc unreadable,
// row not found) we return null and the caller ALLOWS — availability over a check we
// can't make. Same-UID callers (the agent's own curl/git/python) always pass.
import * as fs from 'fs'

// Only the two fields we need — so callers can pass a net.Socket or the CONNECT event's
// Duplex (which is a Socket at runtime) without casts.
type PeerSock = { remotePort?: number; localPort?: number }

// /proc/net/tcp address column is HEXIP:HEXPORT (little-endian ip, big-endian port).
function parsePort(hexAddr: string): number {
  const p = hexAddr.split(':')[1]
  return p ? parseInt(p, 16) : -1
}

function scan(file: string, peerPort: number, ourPort: number): number | null {
  let data: string
  try { data = fs.readFileSync(file, 'utf8') } catch { return null }
  const lines = data.split('\n')
  for (let i = 1; i < lines.length; i++) {
    const cols = lines[i].trim().split(/\s+/)
    if (cols.length < 8) continue
    // cols: sl local_address rem_address st tx_queue:rx_queue tr:when retrnsmt uid ...
    const local = parsePort(cols[1])
    const rem = parsePort(cols[2])
    // The client's socket: its local end is our peer, its remote end is our local port.
    if (local === peerPort && rem === ourPort) {
      const uid = parseInt(cols[7], 10)
      return Number.isNaN(uid) ? null : uid
    }
  }
  return null
}

/** Owning uid of the loopback peer, or null if it can't be determined. */
export function peerUid(sock: PeerSock): number | null {
  const peerPort = sock.remotePort
  const ourPort = sock.localPort
  if (!peerPort || !ourPort) return null
  return scan('/proc/net/tcp', peerPort, ourPort) ?? scan('/proc/net/tcp6', peerPort, ourPort)
}

/**
 * True if the peer is a DIFFERENT local user (so the caller should refuse). False when
 * the peer is us, is undeterminable, or uid support is absent — never blocks the agent's
 * own traffic, only a provably-foreign one.
 */
export function isForeignPeer(sock: PeerSock): boolean {
  if (typeof process.getuid !== 'function') return false
  const peer = peerUid(sock)
  return peer != null && peer !== process.getuid()
}
