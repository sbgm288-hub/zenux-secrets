// Zenux egress proxy (:14322). The half that makes tokenization *protect* instead
// of just observe: outbound requests carry ZNXR_ tokens (the hook swapped the real
// secret out before the command ran); here, at the network edge, each token is
// resolved back to its secret — but ONLY when the destination host matches the
// token's binding. A token sent anywhere else is left unresolved (the request goes
// out useless) and a BLOCKED event is recorded. That's the exfiltration guard.
//
// Plain HTTP is proxied directly. HTTPS is terminated with a per-host leaf cert
// signed by the local CA (lib/ca), inspected, then re-originated over real TLS to
// the upstream with normal certificate validation. The CA key never leaves the box.

import * as http from 'http'
import * as https from 'https'
import * as net from 'net'
import * as tls from 'tls'
import * as fs from 'fs'
import { certForHost, caCertPath } from './lib/ca'
import * as vault from './lib/vault'
import { append, newEvent } from './lib/audit'
import { isForeignPeer } from './lib/peercred'
import { inspectEgress, decodeBodyForScan, refusalMessage, RawEgressFinding } from './lib/egress-scan'

const PORT = Number(process.env.ZNXR_PROXY_PORT || 14322)
const TOKEN_RE = /ZNXR_[0-9a-f]{24}/g

// Upstream TLS validates against PUBLIC roots ONLY (Node's default when `ca` is
// undefined). Adding the local Zenux CA to the UPSTREAM trust store lets an attacker
// mint a Zenux-CA-signed cert for a bound host and, with a name-redirect, receive the
// resolved secret over "valid" TLS — a host-binding bypass (#66). The local CA belongs
// only on the CLIENT-facing leaf certs, never on upstream validation.
//
// The egress tests re-originate to a Zenux-CA origin, so they (and only they) opt back
// in with ZNXR_TRUST_LOCAL_UPSTREAM=1. Production never sets it. When we DO include our
// CA we must re-add the public roots too, because passing `ca` REPLACES Node's default
// bundle (or every public host fails "unable to get local issuer certificate", #33).
const TRUST_LOCAL_UPSTREAM = process.env.ZNXR_TRUST_LOCAL_UPSTREAM === '1'
const upstreamCA = (() => {
  if (!TRUST_LOCAL_UPSTREAM) return undefined   // undefined => Node's default PUBLIC roots
  try { return [...tls.rootCertificates, fs.readFileSync(caCertPath(), 'utf8')] }
  catch { return undefined }
})()

// #65: resolving a token means putting the raw secret on the wire. Do that ONLY over the
// TLS-terminated (https) path — never over plain http, where the secret would traverse the
// network in cleartext and be lifted by any on-path observer. Rare http-only internal APIs
// can opt back in with ZNXR_ALLOW_CLEARTEXT=1 (they accept the cleartext risk explicitly).
const ALLOW_CLEARTEXT = process.env.ZNXR_ALLOW_CLEARTEXT === '1'

interface Rewrite { out: string; resolved: string[]; blocked: string[] }

// Replace every known, host-allowed token in `text` with its secret. Unknown or
// host-mismatched tokens are left verbatim. Returns which tokens did what so the
// caller can emit one audit event per token with the real destination host.
// One normalization for every path into forward(), because host binding compares STRINGS and
// two spellings of the same host must not be two hosts. `new URL()` lowercases for us on the
// plain-HTTP path but leaves a trailing dot, and the CONNECT path did no normalization at all —
// `CONNECT API.EXAMPLE.COM:443` arrived as `API.EXAMPLE.COM`. Both directions failed SAFE (a
// mismatch withholds the secret) so neither was a hole, but both broke legitimate resolution
// for a host the customer spelled slightly differently.
//
// A trailing dot is the DNS root and `api.example.com.` is the same host as `api.example.com`.
// Brackets are kept: `[::1]` is how a URL spells an IPv6 literal and stripping them would make
// two different address families compare equal.
export function normalizeHost(host: string): string {
  let h = (host || '').trim().toLowerCase()
  while (h.endsWith('.') && !h.endsWith('..')) h = h.slice(0, -1)
  return h
}

function rewrite(text: string, host: string, allowResolve: boolean): Rewrite {
  const resolved: string[] = []
  const blocked: string[] = []
  const out = text.replace(TOKEN_RE, tok => {
    const m = vault.meta(tok)
    if (!m) return tok                       // not ours — pass through untouched
    // #68: a private key riding in an outbound HTTP request is exfil, never legitimate
    // use — such a key is used for signing/SSH/TLS, not sent as a bearer token. Never
    // resolve it at egress regardless of host.
    if (/^Private Key/.test(m.type)) { blocked.push(tok); return tok }
    // #65: over cleartext, withhold the secret (leave the inert token), same as a mismatch.
    if (!allowResolve) { blocked.push(tok); return tok }
    // #452 / #95: a token with no host is refused. Resolving it at the first host that
    // answers, then calling bindHost, pinned the credential to whoever won that race.
    // Leave the inert token and leave allowedHost null.
    if (!m.allowedHost || m.allowedHost !== host) { blocked.push(tok); return tok }
    const secret = vault.resolve(tok)
    if (secret == null) return tok
    resolved.push(tok)
    return secret
  })
  return { out, resolved, blocked }
}

function record(event: 'RESOLVED' | 'REFUSED_HOST_MISMATCH', tokens: string[], host: string) {
  for (const token of tokens) {
    try { append(newEvent({ event, tool: 'proxy', token, host })) } catch { /* never block egress */ }
  }
}

// Telemetry for #379. Carries maskSecret()'s preview, the type, the destination, where it was
// found and which decoding exposed it — never the credential. `secretLength` is a separate
// field so it is not inferred from the preview's fixed-width dot run.
function recordRawEgress(findings: RawEgressFinding[], host: string) {
  for (const f of findings) {
    try {
      // Uses the EXISTING event vocabulary (secretType/preview/secretLength/field/meta/host)
      // rather than inventing fields the dashboard's ZnxrEvent does not have — a new field
      // would render as nothing and drift silently, which is the #409 class of defect.
      append(newEvent({
        event: 'RAW_SECRET_EGRESS_BLOCKED', tool: 'proxy', host,
        secretType: f.type, preview: f.preview, secretLength: f.secretLength,
        field: f.where, meta: `${f.view}: ${f.reason}`,
      }))
    } catch { /* telemetry must never decide whether the block happens */ }
  }
}

function recordScanError(reason: string, host: string) {
  try {
    append(newEvent({ event: 'EGRESS_SCAN_ERROR', tool: 'proxy', host, meta: reason }))
  } catch { /* as above */ }
}

function readBody(req: http.IncomingMessage): Promise<Buffer> {
  return new Promise(resolve => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => resolve(Buffer.concat(chunks)))
    req.on('error', () => resolve(Buffer.concat(chunks)))
  })
}

// Forward one (already-decrypted) request to its origin, resolving tokens in the
// request line, headers, and body on the way out.
async function forward(
  secure: boolean,
  host: string,
  port: number,
  req: http.IncomingMessage,
  res: http.ServerResponse,
) {
  const allResolved = new Set<string>()
  const allBlocked = new Set<string>()
  const note = (r: Rewrite) => { r.resolved.forEach(t => allResolved.add(t)); r.blocked.forEach(t => allBlocked.add(t)) }
  // Resolve secrets only over TLS (#65) — never emit plaintext on a cleartext http hop.
  const allowResolve = secure || ALLOW_CLEARTEXT

  // Path (tokens can ride in query strings).
  const pathRw = rewrite(req.url || '/', host, allowResolve); note(pathRw)

  // Headers (Authorization: Bearer ZNXR_…, x-api-key: ZNXR_…, etc).
  const headers: Record<string, string | string[]> = {}
  for (const [k, v] of Object.entries(req.headers)) {
    if (v == null || k === 'proxy-connection') continue
    if (Array.isArray(v)) {
      headers[k] = v.map(s => { const r = rewrite(s, host, allowResolve); note(r); return r.out })
    } else {
      const r = rewrite(v, host, allowResolve); note(r); headers[k] = r.out
    }
  }

  // Body.
  const rawBody = await readBody(req)

  // ── #379: inspect the PLAINTEXT about to leave, before any token is resolved ──────────
  // Deliberately placed after the header/path rewrite is computed but before anything is
  // written upstream, and it reads the ORIGINAL request — never the rewritten text. Scanning
  // post-rewrite would flag Zenux's own authorized resolutions as leaks and refuse the exact
  // thing this boundary exists to permit.
  const decodedForScan = decodeBodyForScan(
    typeof req.headers['content-encoding'] === 'string' ? req.headers['content-encoding'] : undefined,
    rawBody,
  )
  if (decodedForScan.error) {
    // A body that claims an encoding we cannot expand is UNKNOWN, and unknown must not read as
    // clean. Fail closed, and say which of the two it was.
    recordScanError(decodedForScan.error, host)
    res.writeHead(422, { 'content-type': 'text/plain' })
    res.end(`[znxr-proxy] blocked: ${decodedForScan.error}, so this request could not be inspected `
      + `before release to ${host}.\n`)
    return
  }
  const scan = inspectEgress({
    url: req.url || '/', headers: req.headers, body: rawBody, host, secure,
    decoded: decodedForScan.buf ? { buf: decodedForScan.buf, encoding: decodedForScan.encoding } : null,
  })
  if (scan.scanError) {
    recordScanError(scan.scanError, host)
    res.writeHead(422, { 'content-type': 'text/plain' })
    res.end(`[znxr-proxy] blocked: the request could not be inspected (${scan.scanError}), `
      + `so it was not released to ${host}.\n`)
    return
  }
  if (scan.findings.length) {
    recordRawEgress(scan.findings, host)
    res.writeHead(403, { 'content-type': 'text/plain' })
    res.end(refusalMessage(scan.findings, host))
    return
  }

  let body = rawBody
  if (rawBody.length) {
    const r = rewrite(rawBody.toString('utf8'), host, allowResolve); note(r)
    // Re-encode ONLY when a token was actually substituted. The old code rebuilt every body as
    // Buffer.from(text,'utf8'), which mangles any byte that is not valid UTF-8 — an ordinary
    // binary upload came out a different length and corrupted. Leaving the bytes alone when
    // nothing changed is both the correct forwarding behaviour and what lets the byte-level
    // views above mean anything.
    if (r.out !== rawBody.toString('utf8')) {
      body = Buffer.from(r.out, 'utf8')
      if (headers['content-length']) headers['content-length'] = String(body.length)
    }
  }

  // A host-mismatched token is withheld regardless of upstream outcome, so log it
  // now; RESOLVED is logged below only once the host actually answers (#38). Uses
  // the dashboard's vocabulary (REFUSED_HOST_MISMATCH) so the block renders with
  // its real copy instead of an unstyled fallback.
  record('REFUSED_HOST_MISMATCH', [...allBlocked], host)

  const mod = secure ? https : http
  const upstream = mod.request(
    {
      host, port, method: req.method, path: pathRw.out, headers,
      servername: secure ? host : undefined,
      ca: secure ? upstreamCA : undefined,
    },
    up => {
      // The host actually answered — record the secret as delivered (#38), so a failed
      // upstream never shows a misleading RESOLVED. Host-less tokens never reach this
      // list: rewrite() refuses them and does not call bindHost (#452, #95).
      record('RESOLVED', [...allResolved], host)
      res.writeHead(up.statusCode || 502, up.headers)
      up.pipe(res)
    },
  )
  upstream.on('error', err => {
    if (!res.headersSent) res.writeHead(502, { 'content-type': 'text/plain' })
    res.end(`[znxr-proxy] upstream error: ${(err as Error).message}`)
  })
  if (body.length) upstream.write(body)
  upstream.end()
}

// ── Plain HTTP: req.url is absolute (http://host/path) ───────────────────────
const proxy = http.createServer((req, res) => {
  // #64: refuse a token-resolving connection from ANOTHER local user (shared-host exfil).
  if (isForeignPeer(req.socket)) { res.writeHead(403).end('forbidden'); return }
  let target: URL
  try { target = new URL(req.url || '') } catch { res.writeHead(400).end('bad url'); return }
  const port = Number(target.port) || 80
  // rebuild a relative path for the origin request
  ;(req as any).url = target.pathname + target.search
  forward(false, normalizeHost(target.hostname), port, req, res)
})

// ── HTTPS: CONNECT → terminate TLS with the cert for THAT host → inspect →
// re-originate. We use the host from the CONNECT line (not SNI) so IP targets,
// which send no SNI, still get a matching cert.
const mitmHttp = http.createServer((req, res) => {
  const sock = req.socket as any
  const host: string = normalizeHost(sock._znxrHost || (req.headers.host || '').split(':')[0])
  const port: number = sock._znxrPort || Number((req.headers.host || '').split(':')[1]) || 443
  forward(true, host, port, req, res)
})

// A CONNECT tunnel is NOT necessarily TLS. undici — and therefore Node's native `fetch` — routes
// even an http:// target through CONNECT, then speaks cleartext HTTP inside the tunnel. The
// proxy used to wrap every tunnel in TLS unconditionally, so those clients handshaked against a
// server expecting a ClientHello and died with "Response does not match the HTTP/1.1 protocol".
// The request never reached the #379 boundary and the user just saw a broken fetch.
const tunnelHttp = http.createServer((req, res) => {
  const sock = req.socket as any
  const host: string = normalizeHost(sock._znxrHost || (req.headers.host || '').split(':')[0])
  const port: number = sock._znxrPort || Number((req.headers.host || '').split(':')[1]) || 80
  // secure:false — the hop really is cleartext, and the egress policy must see it as such.
  forward(false, host, port, req, res)
})

proxy.on('connect', (req, clientSocket, head) => {
  // #64: same peer check on the TLS tunnel path — reject another local user's CONNECT.
  if (isForeignPeer(clientSocket as unknown as net.Socket)) { try { clientSocket.write('HTTP/1.1 403 Forbidden\r\n\r\n') } catch {} clientSocket.destroy(); return }
  const [rawHost, portStr] = (req.url || '').split(':')
  const host = normalizeHost(rawHost)
  const port = Number(portStr) || 443
  clientSocket.on('error', () => clientSocket.destroy())
  let key: string, cert: string
  try { ({ key, cert } = certForHost(host)) }
  catch { clientSocket.destroy(); return }
  clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
  if (head && head.length) clientSocket.unshift(head)

  // Decide what is actually inside the tunnel instead of assuming. A TLS record always opens
  // with 0x16 (handshake); anything else is a client speaking cleartext HTTP through CONNECT,
  // which undici/native fetch does even for http:// targets.
  const startTunnel = (first: Buffer) => {
    if (first.length && first[0] !== 0x16) {
      ;(clientSocket as any)._znxrHost = host
      ;(clientSocket as any)._znxrPort = Number(portStr) || 80
      ;(tunnelHttp as unknown as net.Server).emit('connection', clientSocket)
      return
    }
    const tlsSocket = new tls.TLSSocket(clientSocket, { isServer: true, key, cert })
    ;(tlsSocket as any)._znxrHost = host
    ;(tlsSocket as any)._znxrPort = port
    tlsSocket.on('error', () => tlsSocket.destroy())
    // tlsSocket is already-decrypted plaintext to the http parser
    ;(mitmHttp as unknown as net.Server).emit('connection', tlsSocket)
  }

  // Decide from bytes already in hand when a client pipelined them into the CONNECT.
  if (head && head.length) { startTunnel(head); return }

  // Otherwise peek in PAUSED mode: read(1), put it back, then hand the socket over. Using
  // `once('data')` here instead switches the socket to flowing mode, and the byte unshifted
  // back is then delivered to a listener that no longer exists — the ClientHello is lost and
  // every TLS tunnel hangs until it times out. That is exactly how the first version of this
  // change broke znxr-proxy-test, boundary-wire and egress-launch-e2e at once.
  const peek = () => {
    const chunk = clientSocket.read(1) as Buffer | null
    if (chunk === null) { clientSocket.once('readable', peek); return }
    clientSocket.unshift(chunk)
    startTunnel(chunk)
  }
  peek()
})

export function start(port = PORT) {
  proxy.listen(port, '127.0.0.1', () => {
    // Log the ACTUAL bound port (port 0 asks the OS for a free one — used by the
    // self-test). Diagnostics go to stderr so `znxr-launch -- cmd` keeps stdout clean.
    const actual = (proxy.address() as import('net').AddressInfo | null)?.port ?? port
    console.error(`[znxr] egress proxy on http://localhost:${actual}  (HTTP + HTTPS MITM)`)
  })
  return proxy
}

// NOTE: no `if (require.main === module) start()` here on purpose. The two real callers
// (znxr-daemon, znxr-launch) call start() explicitly, and esbuild bundles this module INTO
// other entrypoints (e.g. znxr-verify) where `require.main === module` misfires and would
// auto-start a second proxy on :14322 — the bug behind #86. Do not re-add it.
