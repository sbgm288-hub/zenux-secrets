// Which of the user's files currently hold ZNXR_ tokens (#196).
//
// A tokenized `.env` is the product working exactly as designed — the plaintext never reached
// disk — and it is also the single most likely reason someone uninstalls. The user's own
// processes (`npm run dev`, a systemd unit, a Docker build) do not go through the egress
// proxy, so they read the token verbatim and get a 401 with nothing in it that says Zenux.
//
// Recovery has existed since #254 (`znxr-restore --list/--all`). What was missing is anyone
// TELLING the user, so the first signal is not an unexplained 401. That needs the same answer
// in three places — the PostToolUse reminder, the daemon status, the dashboard — which is why
// the definition lives here instead of being reimplemented per surface with three different
// ideas of what counts.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')
const AUDIT = path.join(DIR, 'audit.jsonl')

const TOKEN_RE = /ZNXR_[0-9a-f]{24}/

// A tokenized file is only worth reporting while it is still broken. Reading every candidate
// costs a stat + read, and this runs on the daemon's status path, so cap what we will read.
const MAX_CHECK_BYTES = 5_000_000

/**
 * Paths that still exist AND still contain a token, newest-known first-sorted.
 *
 * Source of truth is the audit log's `targetPath`, recorded on every INTERCEPTED event that
 * had one (#254). A file the user already restored, deleted or rewrote is deliberately NOT
 * reported: listing files that are fine is how a warning surface gets muted.
 */
export function tokenizedFiles(auditPath = AUDIT): string[] {
  let raw: string
  try { raw = fs.readFileSync(auditPath, 'utf8') } catch { return [] }

  const paths = new Set<string>()
  for (const line of raw.split('\n')) {
    if (!line.trim()) continue
    let r: any
    try { r = JSON.parse(line) } catch { continue }
    if (r?.event === 'INTERCEPTED' && typeof r.targetPath === 'string' && r.targetPath) paths.add(r.targetPath)
  }

  return [...paths].filter(p => {
    try {
      const st = fs.statSync(p)
      if (!st.isFile() || st.size > MAX_CHECK_BYTES) return false
      return TOKEN_RE.test(fs.readFileSync(p, 'utf8'))
    } catch { return false }
  }).sort()
}

/**
 * Did Zenux itself put tokens into this exact path?
 *
 * Same source of truth as `tokenizedFiles()` — an `INTERCEPTED` row whose `targetPath` is
 * this file — so the two surfaces cannot disagree about authorship. Both PreToolUse
 * runtimes record it (`znxr-hook.ts` and `hook-go/main.go`), so this is populated on the
 * CLI path as well as the plugin path.
 *
 * The file-content test alone cannot answer this (#261): any file that merely MENTIONS a
 * `ZNXR_` token matches it — documentation, a test fixture, this repo's own landing copy —
 * and telling someone Zenux rewrote a file it never touched is a false alarm that ends in
 * `zenux restore --all` against a file that was never broken.
 *
 * Scanned rather than indexed on purpose: the caller is expected to reach this only after a
 * cheap check already matched, so the audit read stays off the common path.
 */
export function wasTokenizedByZenux(p: string, auditPath = AUDIT): boolean {
  let raw: string
  try { raw = fs.readFileSync(auditPath, 'utf8') } catch { return false }

  for (const line of raw.split('\n')) {
    // Cheap reject before JSON.parse — most rows carry no targetPath at all.
    if (!line.includes('"targetPath"')) continue
    let r: any
    try { r = JSON.parse(line) } catch { continue }
    if (r?.event === 'INTERCEPTED' && r.targetPath === p) return true
  }
  return false
}

/**
 * The one sentence every surface says about it. Kept here so the dashboard, the daemon and
 * the hook cannot describe the same condition three different ways.
 */
export function tokenizedFilesMessage(files: string[]): string {
  if (files.length === 0) return ''
  const which = files.length === 1 ? files[0] : `${files.length} files (${files[0]} and ${files.length - 1} more)`
  return `${which} currently hold ZNXR_ tokens instead of real credentials. `
    + 'Your own processes — npm run dev, a systemd unit, a Docker build — do not go through the Zenux proxy, '
    + 'so they read the token verbatim and fail to authenticate. Put the real values back with: zenux restore --all'
}
