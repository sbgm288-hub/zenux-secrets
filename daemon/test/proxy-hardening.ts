// Proxy-hardening regression tranche. Runs WITHOUT ZNXR_TRUST_LOCAL_UPSTREAM (the
// production default) and proves the two egress-oracle fixes:
//   #66  the proxy does NOT trust a Zenux-CA-signed cert for an upstream host, so an
//        attacker can't impersonate the bound host and receive the resolved secret.
//   #65  the proxy does NOT resolve a token over plain http, so the secret never rides
//        the wire in cleartext.
// Uses a real curl through the real proxy (skip-pass where curl is absent, like the
// launch e2e). Origins run in THIS event loop, so curl is spawned async (a blocking
// child would deadlock the round-trip).
import * as http from 'http'
import * as https from 'https'
import * as net from 'net'
import * as os from 'os'
import { spawn, spawnSync } from 'child_process'
import { ensureCA, certForHost, caCertPath } from '../lib/ca'
import * as vault from '../lib/vault'
import { peerUid, isForeignPeer } from '../lib/peercred'
import { Checker } from './_util'

const PROXY_PORT = 14357
const TLS_ORIGIN = 8467   // https origin presenting a Zenux-CA cert (impersonation target)
const HTTP_ORIGIN = 8468  // plain-http echo origin (cleartext target)
process.env.ZNXR_PROXY_PORT = String(PROXY_PORT)

function curl(args: string[]): Promise<string> {
  return new Promise((res, rej) => {
    const c = spawn('curl', args)
    let o = ''
    c.stdout.on('data', d => (o += d.toString('utf8')))
    c.stderr.on('data', () => {})
    c.on('error', rej)
    c.on('close', () => res(o))
  })
}

async function main() {
  const c = new Checker()

  // #64: the peer-UID resolver must identify our OWN loopback connection as same-user, so
  // the proxy never blocks the agent's own curl/git/python. (Cross-user rejection is
  // verified by logic — a second local user isn't available in the test environment.)
  await new Promise<void>(resolve => {
    const srv = net.createServer(s => {
      const me = typeof process.getuid === 'function' ? process.getuid() : null
      c.ok(!isForeignPeer(s) && (me === null || peerUid(s) === me),
        '#64 own loopback peer resolved as same-user — agent traffic not blocked')
      s.destroy(); srv.close(); resolve()
    })
    srv.listen(0, '127.0.0.1', () => net.connect((srv.address() as net.AddressInfo).port, '127.0.0.1'))
  })

  if (spawnSync('sh', ['-c', 'command -v curl']).status !== 0) {
    c.info('proxy-hardening: curl not available — remaining checks SKIPPED')
    print(c); process.exit(c.fail ? 1 : 0)
  }
  ensureCA()
  const REAL = 'sk-ant-api03-' + 'HARDENING_SECRET_do_not_leak_01'

  // https origin with a Zenux-CA-signed cert for 127.0.0.1 (what an attacker would mint).
  const { key, cert } = certForHost('127.0.0.1')
  const tlsSrv = https.createServer({ key, cert }, (req, res) => {
    res.writeHead(200); res.end(JSON.stringify({ auth: req.headers.authorization || '' }))
  })
  await new Promise<void>(r => tlsSrv.listen(TLS_ORIGIN, '127.0.0.1', r))

  // plain-http echo origin.
  const httpSrv = http.createServer((req, res) => {
    res.writeHead(200); res.end(JSON.stringify({ auth: req.headers.authorization || '' }))
  })
  await new Promise<void>(r => httpSrv.listen(HTTP_ORIGIN, '127.0.0.1', r))

  const { start } = require('../znxr-proxy')  // required here so the default (no flag) applies
  start(PROXY_PORT)
  await new Promise(r => setTimeout(r, 400))

  // #66: token bound to 127.0.0.1; the origin presents a Zenux-CA cert. With the hardened
  // default the proxy's UPSTREAM validation (public roots) rejects it — secret withheld.
  const t66 = vault.issue(REAL, 'Anthropic API Key', '127.0.0.1')
  const out66 = await curl([
    '-s', '--max-time', '8', '--cacert', caCertPath(),   // trust the proxy's client-facing leaf
    '-x', `http://127.0.0.1:${PROXY_PORT}`, `https://127.0.0.1:${TLS_ORIGIN}/`,
    '-H', `Authorization: Bearer ${t66}`,
  ])
  c.ok(!out66.includes(REAL), '#66 Zenux-CA upstream rejected — secret NOT delivered over impersonated TLS')

  // #65: same bound host, plain http. The proxy must withhold (echo the inert token).
  const t65 = vault.issue(REAL + '-2', 'Anthropic API Key', '127.0.0.1')
  const out65 = await curl([
    '-s', '--max-time', '8', '-x', `http://127.0.0.1:${PROXY_PORT}`, `http://127.0.0.1:${HTTP_ORIGIN}/`,
    '-H', `Authorization: Bearer ${t65}`,
  ])
  c.ok(out65.includes(t65) && !out65.includes(REAL + '-2'),
    '#65 cleartext http — token withheld, real secret NOT put on the wire')

  tlsSrv.close(); httpSrv.close()
  print(c)
  process.exit(c.fail ? 1 : 0)
}

function print(c: Checker) { for (const l of c.lines) console.log(l) }

main().catch(e => { console.error(e); process.exit(1) })
