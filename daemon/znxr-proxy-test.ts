// End-to-end proof of the egress proxy WITHOUT touching the system trust store:
// the client validates the proxy's MITM cert against the local CA explicitly
// (ca: [caCert]) — exactly what a system-trusted CA would do, but scoped to the test.
//
// Topology (all loopback, no DNS, no system changes):
//   origin A  https on 127.0.0.1  — the token's allowed host
//   origin B  https on 127.0.0.2  — a different host (exfil target)
//   proxy     on 127.0.0.1:14399
// A token bound to 127.0.0.1 must resolve to the real secret ONLY at A, and must
// stay an unresolved token at B (with a BLOCKED event).

import * as https from 'https'
import * as net from 'net'
import * as tls from 'tls'
import * as fs from 'fs'
import { ensureCA, certForHost, caCertPath } from './lib/ca'
import * as vault from './lib/vault'
import { readAll } from './lib/audit'
import { start } from './znxr-proxy'

const PROXY_PORT = 14399
const SECRET = 'ZNXR_790895995a2d63ff8da30294'
const ORIGIN_PORT = 8443

function origin(ip: string): Promise<void> {
  const { key, cert } = certForHost(ip)
  const srv = https.createServer({ key, cert }, (req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ authorization: req.headers.authorization || '' }))
  })
  return new Promise(r => srv.listen(ORIGIN_PORT, ip, () => r()))
}

// Drive a GET through the proxy with CONNECT, validating the MITM cert via our CA.
function throughProxy(host: string, bearer: string): Promise<string> {
  const caCert = fs.readFileSync(caCertPath())
  return new Promise((resolve, reject) => {
    const sock = net.connect(PROXY_PORT, '127.0.0.1', () => {
      sock.write(`CONNECT ${host}:${ORIGIN_PORT} HTTP/1.1\r\nHost: ${host}:${ORIGIN_PORT}\r\n\r\n`)
    })
    let banner = ''
    const onData = (d: Buffer) => {
      banner += d.toString('utf8')
      if (banner.includes('\r\n\r\n')) {
        sock.removeListener('data', onData)
        if (!/200/.test(banner.split('\r\n')[0])) return reject(new Error('CONNECT failed: ' + banner))
        const tlsSock = tls.connect({ socket: sock, servername: host, ca: [caCert] }, () => {
          tlsSock.write(
            `GET / HTTP/1.1\r\nHost: ${host}:${ORIGIN_PORT}\r\n` +
            `Authorization: Bearer ${bearer}\r\nConnection: close\r\n\r\n`,
          )
        })
        let resp = ''
        tlsSock.on('data', c => (resp += c.toString('utf8')))
        tlsSock.on('end', () => {
          // Response may be chunked (transfer-encoding); pull the JSON object out
          // of whatever framing surrounds it rather than assuming content-length.
          const head = resp.indexOf('\r\n\r\n')
          const raw = head >= 0 ? resp.slice(head + 4) : resp
          const m = raw.match(/\{[\s\S]*\}/)
          try { resolve(JSON.parse(m ? m[0] : raw).authorization) } catch { reject(new Error('bad body: ' + resp)) }
        })
        tlsSock.on('error', reject)
      }
    }
    sock.on('data', onData)
    sock.on('error', reject)
  })
}

async function main() {
  ensureCA()
  await origin('127.0.0.1')
  await origin('127.0.0.2')
  start(PROXY_PORT)
  await new Promise(r => setTimeout(r, 300))

  const token = vault.issue(SECRET, 'Anthropic API Key', '127.0.0.1')
  console.log('token:', token, '(bound to 127.0.0.1)')

  // #68: a Private Key must NEVER resolve at egress, even at its own bound host — a key in
  // an outbound HTTP request is exfil, not use. Bound to the SAME allowed host as above.
  const pkToken = vault.issue('PK-PLAINTEXT-should-never-resolve', 'Private Key', '127.0.0.1')

  const before = readAll().length
  const atAllowed = await throughProxy('127.0.0.1', token)
  const atOther = await throughProxy('127.0.0.2', token)
  const atPrivKey = await throughProxy('127.0.0.1', pkToken)
  const events = readAll().slice(before)

  const resolvedOK = atAllowed === `Bearer ${SECRET}`
  const blockedOK = atOther === `Bearer ${token}`           // token NOT resolved at wrong host
  const privKeyWithheld = atPrivKey === `Bearer ${pkToken}` // #68: withheld even at bound host
  const noSecretLeak = !JSON.stringify(events).includes(SECRET)
  const hasResolved = events.some(e => e.event === 'RESOLVED' && e.host === '127.0.0.1' && e.token === token)
  const hasBlocked = events.some(e => e.event === 'REFUSED_HOST_MISMATCH' && e.host === '127.0.0.2' && e.token === token)

  // #452 / #95: a host-less token is refused at every host and is not pinned to the first one.
  const tofuSecret = 'ZNXR_aaaa1111bbbb2222cccc3333'
  const tofuToken = vault.issue(tofuSecret, 'GitHub Token', null)
  const tofuBefore = readAll().length
  const tofuFirst = await throughProxy('127.0.0.1', tofuToken)
  const tofuBound = vault.meta(tofuToken)?.allowedHost
  const tofuOther = await throughProxy('127.0.0.2', tofuToken)
  const tofuEvents = readAll().slice(tofuBefore)
  const tofuRefusedFirst = tofuFirst === `Bearer ${tofuToken}` && !tofuFirst.includes(tofuSecret)
  const tofuNoBindEvent = !tofuEvents.some(e => e.event === 'TOFU_BIND')
  const tofuRefusedEvent = tofuEvents.some(e => e.event === 'REFUSED_HOST_MISMATCH' && e.host === '127.0.0.1' && e.token === tofuToken)
  const tofuStillUnbound = tofuBound == null
  const tofuRefusedOther = tofuOther === `Bearer ${tofuToken}` && vault.meta(tofuToken)?.allowedHost == null

  const checks: [string, boolean][] = [
    ['allowed host received the REAL secret', resolvedOK],
    ['wrong host received only the token (secret withheld)', blockedOK],
    ['private key withheld even at its bound host (#68)', privKeyWithheld],
    ['no raw secret in the audit log', noSecretLeak],
    ['RESOLVED event recorded for 127.0.0.1', hasResolved],
    ['REFUSED_HOST_MISMATCH event recorded for 127.0.0.2', hasBlocked],
    ['host-less token is not resolved on first egress (#452)', tofuRefusedFirst],
    ['host-less token records REFUSED_HOST_MISMATCH, not TOFU_BIND (#95)', tofuNoBindEvent && tofuRefusedEvent],
    ['host-less token stays unbound after the first host answers', tofuStillUnbound],
    ['a later host does not bind it either', tofuRefusedOther],
  ]
  let pass = 0
  for (const [name, ok] of checks) { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`); if (ok) pass++ }
  console.log(`\n${pass}/${checks.length} passed`)
  console.log('  at allowed:', atAllowed.slice(0, 24) + '…')
  console.log('  at other  :', atOther.slice(0, 24) + '…')
  process.exit(pass === checks.length ? 0 : 1)
}

main().catch(e => { console.error(e); process.exit(1) })
