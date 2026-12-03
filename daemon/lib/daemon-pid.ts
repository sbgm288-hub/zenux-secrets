// Verifying a stale/reused daemon.pid actually still names our daemon, before signaling
// it (#183). daemon.pid is written once by the detached-spawn fallback and never cleaned
// up on an abnormal daemon exit (OOM-kill, `kill -9`, reboot). The OS is free to reuse that
// PID number for an unrelated process afterward — especially likely for low PIDs right
// after boot. Killing on the number alone risks SIGTERM'ing a process we don't own, which
// is unacceptable for an installer/uninstaller. Verify identity first; if identity can't be
// determined, treat the pid as "not ours" and leave it alone rather than guess yes.
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'

/** True only if `pid` is alive AND its command line names znxr-daemon. */
export function isZenuxDaemon(pid: number): boolean {
  if (!(pid > 0)) return false
  try { process.kill(pid, 0) } catch { return false } // not alive, or not signalable by us

  // Linux: read the real argv from /proc — exact, no shell/locale parsing involved.
  try {
    const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8')
    if (cmdline) return cmdline.includes('znxr-daemon')
  } catch { /* not Linux, or /proc unreadable — fall through to ps */ }

  // macOS has no /proc — ask the OS itself for the one process's full command.
  try {
    const r = spawnSync('ps', ['-p', String(pid), '-o', 'command='], { encoding: 'utf8' })
    if (r.status === 0) return (r.stdout || '').includes('znxr-daemon')
  } catch { /* ps unavailable */ }

  return false // undeterminable — never guess yes
}

/**
 * Stop the daemon recorded in `<zenuxDir>/daemon.pid`, but ONLY if that pid still is a
 * Zenux daemon process. A stale/reused pid is left un-signaled; the pid file is always
 * cleared so a dead entry doesn't linger to be misread again later.
 */
export function stopRecordedDaemon(zenuxDir: string): void {
  const pidFile = path.join(zenuxDir, 'daemon.pid')
  let pid = 0
  try { pid = Number(fs.readFileSync(pidFile, 'utf8').trim()) } catch { return } // no pid file
  if (isZenuxDaemon(pid)) {
    try { process.kill(pid) } catch { /* already gone */ }
  }
  try { fs.rmSync(pidFile, { force: true }) } catch { /* ignore */ }
}
