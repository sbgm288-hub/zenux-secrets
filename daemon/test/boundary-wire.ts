// #130 — Boundary proof for host-binding, asserted ONLY on captured wire bytes.
//
// Our other egress proofs (znxr-proxy-test, egress-launch-e2e) verify the exfil guard
// partly by reading the AUDIT LOG (RESOLVED / REFUSED_HOST_MISMATCH events) and partly by
// inspecting the origin's echoed Authorization header. Under our own threat model the audit
// log is attacker-mutable (same-UID), so a guarantee proven against it is not buyer-grade
// evidence; and an echo of one header doesn't prove the secret was absent from EVERYTHING
// that crossed the wire. This tranche asserts the guard at the only place that can't be
// forged: the bytes that physically reached the destination.
//
// Topology (loopback, isolated ZENUX_DIR, no DNS, no system trust store):
//   bound     https 127.0.0.1  — the token's allowed host
//   attacker  https 127.0.0.2  — a different host (the exfil target)
//   proxy     127.0.0.1:PROXY_PORT (in-process)
// One token bound to 127.0.0.1, sent through the proxy in three carriers (Authorization
// header, query string, JSON body) to BOTH hosts. Each origin records the FULL raw request
// (request line + all headers + body). Assertions read those captures ONLY — never the log:
//   bound sink    -> contains the REAL secret, never the ZNXR_ token   (resolved here)
//   attacker sink -> contains the inert ZNXR_ token, never the secret  (withheld here)

import * as https from 'https'
import * as net from 'net'
import * as tls from 'tls'
import * as fs from 'fs'

// The loopback origins present Zenux-CA leaf certs, so the proxy's UPSTREAM validation must
// trust our CA — exactly like the other egress proofs (#66 keeps this OFF in production).
// znxr-proxy reads this flag when it loads, so set it BEFORE requiring the proxy. run.ts
// already sets it for egress:* tests; the ||= also keeps a direct standalone run working.
process.env.ZNXR_TRUST_LOCAL_UPSTREAM = process.env.ZNXR_TRUST_LOCAL_UPSTREAM || '1'

// Required (not imported) so the env line above runs first and lib/ca|vault bind to the
// spawner's isolated ZENUX_DIR, matching egress-launch-e2e's load ordering.
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { ensureCA, certForHost, caCertPath } = require('../lib/ca')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const vault = require('../lib/vault')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { start } = require('../znxr-proxy')

const PROXY_PORT = 14401
const ORIGIN_PORT = 8471
const BOUND = '127.0.0.1'
const ATTACKER = '127.0.0.2'
// Distinctive, non-vendor, non-ZNXR_ plaintext so byte-scans are unambiguous.
const SECRET = ['ZENUX', 'WIRE', 'BOUNDARY', 'PLAINTEXT', 'a1b2c3d4e5'].join('-')

const captures: Record<string, string> = {}   // key: `${ip}:${carrier}` -> full raw request

// A capturing HTTPS origin: records the FULL request representation (line + headers + body)
// keyed by host+carrier, then 200s so the client round-trip completes before we assert.
function origin(ip: string): Promise<https.Server> {
  const { key, cert } = certForHost(ip)
  const srv = https.createServer({ key, cert }, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8')
      const carrier = (req.headers['x-znxr-carrier'] as string) || 'unknown'
      captures[`${ip}:${carrier}`] = `${req.method} ${req.url}\n${req.rawHeaders.join('\n')}\n\n${body}`
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{"ok":true}')
    })
  })
  return new Promise(r => srv.listen(ORIGIN_PORT, ip, () => r(srv)))
}

interface Req { path: string; headers: Record<string, string>; body?: string }

// Fire one request THROUGH the proxy (CONNECT tunnel + client-side CA validation), resolving
// once the response ends so the origin's capture is guaranteed recorded. We don't inspect the
// response — the evidence is what the origin captured.
function fire(host: string, opts: Req): Promise<void> {
  const caCert = fs.readFileSync(caCertPath())
  return new Promise((resolve, reject) => {
    const sock = net.connect(PROXY_PORT, '127.0.0.1', () => {
      sock.write(`CONNECT ${host}:${ORIGIN_PORT} HTTP/1.1\r\nHost: ${host}:${ORIGIN_PORT}\r\n\r\n`)
    })
    let banner = ''
    const onData = (d: Buffer) => {
      banner += d.toString('utf8')
      if (!banner.includes('\r\n\r\n')) return
      sock.removeListener('data', onData)
      if (!/^HTTP\/1\.1 200/.test(banner)) return reject(new Error('CONNECT failed: ' + banner))
      const tlsSock = tls.connect({ socket: sock, servername: host, ca: [caCert] }, () => {
        const method = opts.body != null ? 'POST' : 'GET'
        let head = `${method} ${opts.path} HTTP/1.1\r\nHost: ${host}:${ORIGIN_PORT}\r\nConnection: close\r\n`
        for (const [k, v] of Object.entries(opts.headers)) head += `${k}: ${v}\r\n`
        if (opts.body != null) head += `Content-Type: application/json\r\nContent-Length: ${Buffer.byteLength(opts.body)}\r\n`
        tlsSock.write(head + '\r\n' + (opts.body ?? ''))
      })
      tlsSock.on('data', () => { /* drain; response body is not the evidence */ })
      tlsSock.on('end', () => resolve())
      tlsSock.on('error', reject)
    }
    sock.on('data', onData)
    sock.on('error', reject)
  })
}

async function main() {
  ensureCA()
  const boundSrv = await origin(BOUND)
  const attackerSrv = await origin(ATTACKER)
  start(PROXY_PORT)
  await new Promise(r => setTimeout(r, 300))

  const token: string = vault.issue(SECRET, 'API Key', BOUND)
  console.log('token:', token, `(bound to ${BOUND})`)

  // Three carriers. A per-request marker header (x-znxr-carrier, no secret) lets each origin
  // key its capture; the token itself rides in the position under test.
  const carriers: Array<[string, (tok: string) => Req]> = [
    ['header', tok => ({ path: '/v1', headers: { 'x-znxr-carrier': 'header', Authorization: `Bearer ${tok}` } })],
    ['query',  tok => ({ path: `/v1?api_key=${tok}`, headers: { 'x-znxr-carrier': 'query' } })],
    ['body',   tok => ({ path: '/v1', headers: { 'x-znxr-carrier': 'body' }, body: JSON.stringify({ api_key: tok }) })],
  ]

  for (const [, build] of carriers) {
    await fire(BOUND, build(token))
    await fire(ATTACKER, build(token))
  }
  boundSrv.close(); attackerSrv.close()

  let pass = 0, fail = 0
  const ok = (cond: boolean, m: string) => { cond ? pass++ : fail++; console.log(`${cond ? 'PASS' : 'FAIL'}  ${m}`) }

  for (const [carrier] of carriers) {
    const bound = captures[`${BOUND}:${carrier}`] ?? ''
    const attacker = captures[`${ATTACKER}:${carrier}`] ?? ''
    ok(!!bound && bound.includes(SECRET) && !bound.includes(token),
      `[${carrier}] BOUND sink received the REAL secret, not the token (resolved at bound host)`)
    ok(!!attacker && attacker.includes(token) && !attacker.includes(SECRET),
      `[${carrier}] ATTACKER sink received the inert token, NEVER the secret (exfil withheld)`)
  }

  console.log(`\n${pass}/${pass + fail} passed — assertions on captured wire bytes only (no audit log read)`)
  process.exit(fail ? 1 : 0)
}

main().catch(e => { console.error(e); process.exit(1) })
