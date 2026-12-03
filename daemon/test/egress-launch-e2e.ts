// #3e — end-to-end egress proof through the REAL launch path, env-scoped CA only.
//
// The loopback proxy test (znxr-proxy-test.ts) drives the proxy with a hand-rolled
// CONNECT client. This test instead runs an actual third-party client (curl) under
// `znxr-launch -- <cmd>` and proves the wrapper's env wiring (HTTPS_PROXY +
// CURL_CA_BUNDLE) routes the request through the MITM proxy and resolves the token
// at egress — touching NO system trust store (the whole point of #3e).
//
// Topology (loopback, isolated ZENUX_DIR, no DNS, no system changes):
//   origin   https on 127.0.0.1:8459  — the token's allowed host, echoes Authorization
//   proxy    on 127.0.0.1:14388       — started inside the spawned znxr-launch
// A token bound to 127.0.0.1 must arrive at the origin as the REAL secret; a token
// bound elsewhere must arrive unresolved (secret withheld) with a BLOCKED event.

import * as https from 'https'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawn, spawnSync } from 'child_process'

// lib/ca, lib/vault and lib/audit each resolve ZENUX_DIR at module-load time. We
// need an isolated dir, so they're require()'d inside main() AFTER ZENUX_DIR is set
// (a top-level import would bind them to ~/.zenux). In production ZENUX_DIR is set
// in the environment before the process starts, so every process stays consistent.
type CA = typeof import('../lib/ca')
type Vault = typeof import('../lib/vault')
type Audit = typeof import('../lib/audit')

const ORIGIN_PORT = 8459
const PROXY_PORT = 14388
const LAUNCH = path.join(__dirname, '..', 'znxr-launch.ts')
// Assemble the plaintext so no secret-shaped literal sits in source; non-vendor
// shape on purpose — the test asserts byte-equality, not that it's a "real" key.
const SECRET = ['ZENUX', 'E2E', 'PLAINTEXT', '9f3a2b'].join('-')

function origin(ip: string, ca: CA): Promise<https.Server> {
  const { key, cert } = ca.certForHost(ip)
  const srv = https.createServer({ key, cert }, (req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ authorization: req.headers.authorization || '' }))
  })
  return new Promise(r => srv.listen(ORIGIN_PORT, ip, () => r(srv)))
}

// Run `curl https://<host>:PORT/ -H 'Authorization: Bearer <token>'` UNDER the
// launch wrapper. curl honors HTTPS_PROXY + CURL_CA_BUNDLE, both set by the wrapper.
// Async spawn (not spawnSync): the origin runs in THIS process's event loop, and the
// child's proxy re-originates to it — a blocking child would deadlock that round-trip.
function curlUnderLaunch(host: string, token: string, dir: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn('npx', [
      'ts-node', '--transpile-only', LAUNCH, '--',
      'curl', '-s', '--max-time', '8', `https://${host}:${ORIGIN_PORT}/`,
      '-H', `Authorization: Bearer ${token}`,
    ], { env: { ...process.env, ZENUX_DIR: dir, ZNXR_PROXY_PORT: String(PROXY_PORT) } })
    let out = ''
    child.stdout.on('data', d => (out += d.toString('utf8')))
    child.on('error', reject)
    child.on('close', () => {
      const body = out.match(/\{[\s\S]*\}/)
      if (!body) return reject(new Error(`no JSON from curl: ${out}`))
      try { resolve(JSON.parse(body[0]).authorization) } catch (e) { reject(e) }
    })
  })
}

async function main() {
  // Needs a real curl (honors HTTPS_PROXY + CURL_CA_BUNDLE). Skip-pass where absent
  // so the deploy gate stays green on a curl-less build box; the loopback proxy test
  // still covers the core resolution logic without curl.
  if (spawnSync('sh', ['-c', 'command -v curl']).status !== 0) {
    console.log('SKIP  curl not available — egress launch e2e skipped'); process.exit(0)
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-e2e-'))
  process.env.ZENUX_DIR = dir
  const ca: CA = require('../lib/ca')
  const vault: Vault = require('../lib/vault')
  const { readAll }: Audit = require('../lib/audit')
  ca.ensureCA()
  const srv = await origin('127.0.0.1', ca)

  const token = vault.issue(SECRET, 'API Key', '127.0.0.1')
  console.log('token:', token, '(bound to 127.0.0.1)')
  // A second token bound to a different host — must be withheld at 127.0.0.1.
  const foreign = vault.issue(SECRET + '-2', 'API Key', '10.0.0.9')

  const before = readAll().length
  const atAllowed = await curlUnderLaunch('127.0.0.1', token, dir)
  const atForeign = await curlUnderLaunch('127.0.0.1', foreign, dir)
  const events = readAll().slice(before)
  srv.close()

  const checks: [string, boolean][] = [
    ['curl under launch reached the proxy and got the REAL secret', atAllowed === `Bearer ${SECRET}`],
    ['host-mismatched token withheld (arrived as the raw token)', atForeign === `Bearer ${foreign}`],
    ['no raw secret in the audit log', !JSON.stringify(events).includes(SECRET)],
    ['RESOLVED event recorded at 127.0.0.1', events.some(e => e.event === 'RESOLVED' && e.token === token)],
    ['REFUSED_HOST_MISMATCH event recorded for the foreign-bound token', events.some(e => e.event === 'REFUSED_HOST_MISMATCH' && e.token === foreign)],
  ]
  let pass = 0
  for (const [name, ok] of checks) { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`); if (ok) pass++ }
  console.log(`\n${pass}/${checks.length} passed`)
  console.log('  at allowed:', atAllowed.slice(0, 28) + '…')
  console.log('  foreign   :', atForeign.slice(0, 28) + '…')
  fs.rmSync(dir, { recursive: true, force: true })
  process.exit(pass === checks.length ? 0 : 1)
}

main().catch(e => { console.error(e); process.exit(1) })
