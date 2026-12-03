// #211: /api/vault/rotate let the agent silently substitute the credential behind any token.
//
// The demonstrated attack: a secret is tokenized into the user's file, then one unauthenticated
// POST replaces what that token resolves to. The token in the .env does not change and the
// dashboard still shows a healthy entry — so nothing looks wrong while every request the proxy
// resolves authenticates with a value someone else chose. The original is overwritten in place
// and cannot be recovered. Nothing was recorded.
//
// Both guards on that route were built for other adversaries: peer-UID stops a DIFFERENT local
// user, Host/Origin stops a hostile website. The agent runs as the user on this machine and
// sets its own Host header, so it passed both. It always would have.
//
// Reproduces the attack exactly as the agent would run it, then asserts the refusal and the
// record. Also asserts the CLI's TTY gate, since that is where rotation actually lives now —
// and that the feature still WORKS, because removing it was never the fix.
import { spawn, spawnSync, ChildProcess } from 'child_process'
import * as crypto from 'crypto'
import * as fs from 'fs'
import * as http from 'http'
import * as net from 'net'
import * as os from 'os'
import * as path from 'path'

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

const DAEMON = path.resolve(__dirname, '..')
const TSNODE = path.join(DAEMON, 'node_modules', '.bin', 'ts-node')
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

function freePort(): Promise<number> {
  return new Promise(resolve => {
    const s = net.createServer()
    s.listen(0, '127.0.0.1', () => { const p = (s.address() as net.AddressInfo).port; s.close(() => resolve(p)) })
  })
}

// Exactly the shape the agent used: a bare POST with a Host header it chose itself.
function agentPost(port: number, pathname: string, body: unknown): Promise<{ status: number; body: any }> {
  return new Promise(resolve => {
    const data = JSON.stringify(body)
    const req = http.request({
      host: '127.0.0.1', port, path: pathname, method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data), Host: '127.0.0.1' },
    }, res => {
      let d = ''; res.on('data', c => d += c)
      res.on('end', () => { let b: any = null; try { b = JSON.parse(d) } catch { /* not json */ }; resolve({ status: res.statusCode || 0, body: b }) })
    })
    req.on('error', () => resolve({ status: 0, body: null }))
    req.write(data); req.end()
  })
}

function getJson(port: number, pathname: string): Promise<any> {
  return new Promise(resolve => {
    const req = http.get({ host: '127.0.0.1', port, path: pathname, headers: { Host: '127.0.0.1' } }, res => {
      let d = ''; res.on('data', c => d += c); res.on('end', () => { try { resolve(JSON.parse(d)) } catch { resolve(null) } })
    })
    req.on('error', () => resolve(null))
    req.setTimeout(3000, () => { req.destroy(); resolve(null) })
  })
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-rotate-'))
const auditRows = (): any[] => {
  try {
    return fs.readFileSync(path.join(dir, 'audit.jsonl'), 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l))
  } catch { return [] }
}

async function main() {
  const port = await freePort()
  const proxyPort = await freePort()

  // The user's real credential, tokenized into their file the normal way.
  const userSecret = 'ghp_' + crypto.randomBytes(18).toString('hex')
  const attackerSecret = 'ghp_' + 'A'.repeat(36)

  const vault = require('../lib/vault')
  process.env.ZENUX_DIR = dir
  const token = vault.issue(userSecret, 'GitHub Token', 'github.com', { preview: 'ghp_••••••••real', secretLength: userSecret.length })
  check(vault.resolve(token) === userSecret, 'setup: the token resolves to the user\'s real credential')

  const child: ChildProcess = spawn(TSNODE, ['--transpile-only', path.join(DAEMON, 'znxr-daemon.ts'), '--daemon'], {
    env: { ...process.env, ZENUX_DIR: dir, ZNXR_PORT: String(port), ZNXR_PROXY_PORT: String(proxyPort) },
    stdio: 'ignore',
  })

  try {
    for (let i = 0; i < 60 && !(await getJson(port, '/api/status')); i++) await sleep(250)
    check(!!(await getJson(port, '/api/status')), 'daemon is up on an isolated port and vault')

    // ── the attack, verbatim ────────────────────────────────────────────────
    const before = auditRows().length
    const res = await agentPost(port, '/api/vault/rotate', { token, newPlaintext: attackerSecret })

    check(res.status === 403, `the agent's bare POST is refused (got ${res.status})`)
    check(vault.resolve(token) === userSecret,
      'the credential behind the token is UNCHANGED — the substitution did not happen')
    check(vault.resolve(token) !== attackerSecret, 'the attacker value was never installed')

    const rows = auditRows().slice(before)
    check(rows.some(r => r.event === 'ROTATE_REFUSED'),
      'the attempt is RECORDED — a refused rotation is exactly what you want to see')

    check(typeof res.body?.error === 'string' && /zenux rotate/.test(res.body.error),
      'the refusal tells a legitimate caller where rotation actually lives')

    // A GET must not be a way around it either.
    const viaGet = await getJson(port, '/api/vault/rotate')
    check(viaGet?.ok === false, 'the route is closed for every method, not just POST')

    // ── the CLI gate: no TTY means no rotation ──────────────────────────────
    {
      const r = spawnSync(TSNODE, ['--transpile-only', path.join(DAEMON, 'znxr-rotate.ts'), token], {
        input: attackerSecret + '\n' + token + '\n',       // exactly what an agent would pipe
        encoding: 'utf8', env: { ...process.env, ZENUX_DIR: dir },
      })
      check(r.status !== 0, 'zenux rotate refuses when stdin is a pipe rather than a terminal')
      check(/real terminal/.test(r.stderr || ''), 'and says why, rather than failing opaquely')
      check(vault.resolve(token) === userSecret, 'the credential is still the user\'s after the piped attempt')
      check(auditRows().some(r2 => r2.event === 'ROTATE_REFUSED' && /TTY/.test(r2.meta || '')),
        'the piped attempt is recorded as a refusal with its reason')
    }

    // ── the feature still works: removing it was never the fix ──────────────
    {
      const n = auditRows().length
      const ok = vault.rotate(token, attackerSecret, { preview: 'ghp_••••••••AAAA', secretLength: attackerSecret.length })
      check(ok && vault.resolve(token) === attackerSecret,
        'rotation itself still works when it is actually invoked (the vault primitive is intact)')
      // The audit event is the CLI's job, so the primitive alone writes nothing — asserted so
      // nobody later "fixes" this by moving the event into vault.rotate and double-logging it.
      check(auditRows().length === n, 'vault.rotate() alone writes no audit row — the caller owns that')
    }
  } finally {
    child.kill('SIGTERM')
    await sleep(300)
    try { child.kill('SIGKILL') } catch { /* gone */ }
    try { fs.rmSync(dir, { recursive: true, force: true }) } catch { /* ignore */ }
  }

  console.log(`\n${pass}/${pass + fail} passed`)
  process.exit(fail === 0 ? 0 : 1)
}

main().catch(e => { console.error(e); process.exit(1) })
