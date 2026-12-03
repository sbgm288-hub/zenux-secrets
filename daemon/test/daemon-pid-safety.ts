// #183: a stale/reused daemon.pid must never be blindly signaled. Two cases:
//  1. daemon.pid points at a real but UNRELATED long-lived process -> must be left alone
//     (still alive afterward), and the stale pid file must be cleared.
//  2. daemon.pid points at a real znxr-daemon-named process -> must be killed, same as
//     the pre-fix behavior (no regression on the working case).
import * as fs from 'fs'
import * as path from 'path'
import * as os from 'os'
import { spawn } from 'child_process'

const DIR = process.env.ZENUX_DIR
if (!DIR) { console.log('FAIL setup: ZENUX_DIR not set'); process.exit(1) }

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { stopRecordedDaemon } = require('../lib/daemon-pid')

const pidFile = path.join(DIR, 'daemon.pid')
const alive = (pid: number): boolean => {
  try { process.kill(pid, 0); return true } catch { return false }
}

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

async function main() {
  // ── Case 1: unrelated process must survive ──────────────────────────────
  const unrelated = spawn('sleep', ['100'], { stdio: 'ignore' })
  await new Promise(r => setTimeout(r, 100)) // let it actually start
  fs.writeFileSync(pidFile, String(unrelated.pid))

  stopRecordedDaemon(DIR)
  await new Promise(r => setTimeout(r, 200)) // give a signal, if wrongly sent, time to land

  check(alive(unrelated.pid!), 'unrelated process is NOT killed by a stale daemon.pid')
  check(!fs.existsSync(pidFile), 'stale daemon.pid is cleared even though nothing was killed')
  try { process.kill(unrelated.pid!, 'SIGKILL') } catch { /* already gone */ }

  // ── Case 2: a real znxr-daemon-named process must still be killed ──────
  const fakeDaemonDir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-daemon-fake-'))
  const fakeDaemon = path.join(fakeDaemonDir, 'znxr-daemon.js') // filename is what the check matches on
  fs.writeFileSync(fakeDaemon, 'setInterval(() => {}, 1000)\n')
  const real = spawn(process.execPath, [fakeDaemon], { stdio: 'ignore' })
  await new Promise(r => setTimeout(r, 100))
  fs.writeFileSync(pidFile, String(real.pid))

  stopRecordedDaemon(DIR)
  await new Promise(r => setTimeout(r, 200)) // give SIGTERM a moment to land

  check(!alive(real.pid!), 'a real znxr-daemon process IS killed (no regression)')
  check(!fs.existsSync(pidFile), 'daemon.pid is cleared after killing the real daemon')

  try { process.kill(real.pid!, 'SIGKILL') } catch { /* already gone */ }
  fs.rmSync(fakeDaemonDir, { recursive: true, force: true })

  console.log(`\n${fail === 0 ? 'PASS' : 'FAIL'} daemon-pid-safety: ${pass} passed, ${fail} failed`)
  process.exit(fail === 0 ? 0 : 1)
}

main()
