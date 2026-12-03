// #248: the daemon stopped pushing live events over /ws after hours of uptime while
// /api/status still reported healthy. Nine hours, no signal anywhere, only a restart fixed it.
//
// Two defects, and neither was visible:
//
//   1. broadcast() was an unguarded loop and `seen` was advanced only AFTER it returned. One
//      ws.send() that threw — a half-open socket, backpressure on a slow consumer — aborted
//      the poll with `seen` unchanged, so the next poll retried the same rows and threw again.
//      Forever. Process up, /api/status healthy, audit log filling, dashboard silent.
//   2. fs.watch binds to the inode, so a log replaced by rename left the watch attached to a
//      file nothing writes to any more.
//
//   3. `daemon: true` was the entire health story. A health field that cannot tell "idle" from
//      "broken" is what allowed nine hours to pass.
//
// Runs a real daemon on its own port and ZENUX_DIR — never the user's.
//
// SCOPE, honestly: this is the integration half. It proves the liveness fields are real, that
// the tail survives a log replaced by rename and a log truncated, and that a client killed at
// the socket level does not stop delivery. It does NOT prove the send-throws path — destroying
// a client's socket does not make the real `ws` library throw, so the pre-fix code passes this
// file unchanged. That defect is driven in test/audit-tail.ts against an injected client, and
// that is the file that fails when the guard is removed.
import { spawn, ChildProcess } from 'child_process'
import * as fs from 'fs'
import * as http from 'http'
import * as net from 'net'
import * as os from 'os'
import * as path from 'path'
import { WebSocket } from 'ws'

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

function getStatus(port: number): Promise<any> {
  return new Promise(resolve => {
    const req = http.get({ host: '127.0.0.1', port, path: '/api/status' }, res => {
      let d = ''; res.on('data', c => d += c); res.on('end', () => { try { resolve(JSON.parse(d)) } catch { resolve(null) } })
    })
    req.on('error', () => resolve(null))
    req.setTimeout(3000, () => { req.destroy(); resolve(null) })
  })
}

async function waitUp(port: number, tries = 60): Promise<boolean> {
  for (let i = 0; i < tries; i++) {
    if (await getStatus(port)) return true
    await sleep(250)
  }
  return false
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-watch-'))
const LOG = path.join(dir, 'audit.jsonl')
let n = 0
const appendRow = (extra: Record<string, unknown> = {}) => {
  n++
  fs.appendFileSync(LOG, JSON.stringify({ id: 'row' + n, ts: new Date().toISOString(), event: 'TEST_ROW', tool: 't' + n, ...extra }) + '\n')
}

// Collects events from a live subscriber, exactly as the browser dashboard does.
function subscribe(port: number): Promise<{ ws: WebSocket; got: any[] }> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`)
    const got: any[] = []
    ws.on('message', d => {
      let m: any; try { m = JSON.parse(d.toString()) } catch { return }
      if (Array.isArray(m)) return            // the history frame sent on connect
      got.push(m)
    })
    ws.on('open', () => resolve({ ws, got }))
    ws.on('error', reject)
    setTimeout(() => reject(new Error('ws connect timed out')), 8000)
  })
}

async function main() {
  fs.writeFileSync(LOG, '')
  const port = await freePort()
  const proxyPort = await freePort()
  const child: ChildProcess = spawn(TSNODE, ['--transpile-only', path.join(DAEMON, 'znxr-daemon.ts'), '--daemon'], {
    env: { ...process.env, ZENUX_DIR: dir, ZNXR_PORT: String(port), ZNXR_PROXY_PORT: String(proxyPort) },
    stdio: 'ignore',
  })

  try {
    check(await waitUp(port), 'daemon came up on its own port and ZENUX_DIR')

    // ── liveness is reported at all ──────────────────────────────────────────
    {
      const s = await getStatus(port)
      check(!!s?.watcher, '/api/status exposes a watcher block, not just daemon:true')
      check(typeof s?.watcher?.lastPollAt === 'string', 'watcher reports when the tail loop last ran')
      check(s?.watcher?.lastEventAt === null, 'watcher reports no events seen yet, rather than implying health')
    }

    // ── baseline: a subscriber receives a new row ────────────────────────────
    const first = await subscribe(port)
    await sleep(300)
    appendRow()
    await sleep(1500)
    check(first.got.length === 1, 'a live subscriber receives an appended row')

    {
      const s = await getStatus(port)
      check(typeof s?.watcher?.lastEventAt === 'string', 'watcher records WHEN it last saw a row')
      check(s?.watcher?.eventsBroadcast === 1, 'watcher counts what it has broadcast')
      check(s?.watcher?.clients === 1, 'watcher reports how many subscribers are attached')
    }

    // ── the defect: a client killed at the socket level, not closed cleanly ──
    //    This is the shape that produced the outage — the server still believes the socket
    //    is OPEN, so send() is attempted and throws.
    {
      const doomed = await subscribe(port)
      await sleep(300)
      // Destroy the underlying socket without a close frame.
      ;(doomed.ws as any)._socket?.destroy()

      appendRow()
      appendRow()
      await sleep(2000)

      check(first.got.length === 3, 'a dead subscriber does NOT stop delivery to a healthy one')

      const s = await getStatus(port)
      check(s?.watcher?.eventsBroadcast === 3, 'the watcher kept consuming rows past the dead client')

      // The real regression guard: whatever happened to the dead client, the loop must not be
      // stuck replaying. A NEW subscriber has to work.
      const later = await subscribe(port)
      await sleep(300)
      appendRow()
      await sleep(1500)
      check(later.got.length === 1, 'a subscriber that connects AFTER the failure receives events')
      check(first.got.length === 4, 'and the original subscriber is still being served')
      try { later.ws.close() } catch { /* ignore */ }
    }

    // ── the log replaced by rename: fs.watch was bound to the old inode ──────
    {
      const before = (await getStatus(port))?.watcher?.eventsBroadcast ?? 0
      const replacement = LOG + '.new'
      fs.writeFileSync(replacement, fs.readFileSync(LOG))
      fs.renameSync(replacement, LOG)          // atomic replace, new inode
      await sleep(600)
      appendRow()
      await sleep(2000)
      const s = await getStatus(port)
      check((s?.watcher?.eventsBroadcast ?? 0) > before,
        'a row appended after the log was replaced by rename is still delivered')
    }

    // ── the log SHRINKS: `seen` is a high-water mark and must re-sync (#248) ──
    {
      fs.writeFileSync(LOG, '')                 // truncate to nothing
      n = 0
      await sleep(600)
      const before = (await getStatus(port))?.watcher?.eventsBroadcast ?? 0
      appendRow()
      await sleep(2000)
      const s = await getStatus(port)
      check((s?.watcher?.eventsBroadcast ?? 0) > before,
        'a row appended after the log was truncated is still delivered')
    }

    // ── #196: the daemon can answer "which of my files hold tokens" ──────────
    {
      const envFile = path.join(dir, 'app.env')
      fs.writeFileSync(envFile, 'ANTHROPIC_API_KEY=ZNXR_' + 'a'.repeat(24) + '\n')
      fs.appendFileSync(LOG, JSON.stringify({
        id: 'tf1', ts: new Date().toISOString(), event: 'INTERCEPTED', tool: 'Write', targetPath: envFile,
      }) + '\n')
      await sleep(500)
      const s = await getStatus(port)
      check(Array.isArray(s?.tokenizedFiles) && s.tokenizedFiles.includes(envFile),
        '/api/status names the file that currently holds a token (#196)')
      check(typeof s?.tokenizedFilesMessage === 'string' && s.tokenizedFilesMessage.includes('zenux restore --all'),
        '/api/status carries the message telling the user how to fix it')

      // A file the user already restored must drop off, or the warning gets muted.
      fs.writeFileSync(envFile, 'ANTHROPIC_API_KEY=sk-real\n')
      const s2 = await getStatus(port)
      check(Array.isArray(s2?.tokenizedFiles) && !s2.tokenizedFiles.includes(envFile),
        'a file the user already restored stops being reported')
    }

    try { first.ws.close() } catch { /* ignore */ }
  } finally {
    child.kill('SIGTERM')
    await sleep(300)
    try { child.kill('SIGKILL') } catch { /* already gone */ }
    try { fs.rmSync(dir, { recursive: true, force: true }) } catch { /* ignore */ }
  }

  console.log(`\n${pass}/${pass + fail} passed`)
  process.exit(fail === 0 ? 0 : 1)
}

main().catch(e => { console.error(e); process.exit(1) })
