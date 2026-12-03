// Append-only event log shared between the short-lived hooks (writers) and the
// long-lived daemon (reader + WS broadcaster). JSON-lines at ~/.zenux/audit.jsonl
// (ZENUX_DIR-overridable). Decoupled on purpose: a hook records an event even if
// the daemon is down, so interception never depends on the dashboard being up.

import * as fs from 'fs'
import * as path from 'path'
import * as os from 'os'
import { randomBytes } from 'crypto'

const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')
export const LOG = path.join(DIR, 'audit.jsonl')

export interface ZnxrEvent {
  id: string
  ts: string
  event: string
  tool?: string
  secretType?: string
  token?: string
  meta?: string
  session?: string   // Claude Code session_id — ties events to a real session
  surface?: string   // 'cli' | 'desktop' — where the session runs
  host?: string      // egress destination (proxy RESOLVED/BLOCKED events)
  // Interception evidence (non-leaking) — see lib/patterns.maskSecret.
  preview?: string   // masked value of the caught secret
  secretLength?: number
  field?: string     // input field it was found in (command | content | …)
  project?: string   // cwd basename where it was caught
  // #196: the file this tool call was about to write, when it had one. Without it nothing
  // can tell a user WHICH of their files now holds a ZNXR_ token — which is why a tokenized
  // .env produces an unexplained 401 with no path back. `zenux restore <file>` is useless
  // advice to someone who cannot know which file broke. Local-only, and audit.jsonl is 0600.
  targetPath?: string
}

export function newEvent(e: Omit<ZnxrEvent, 'id' | 'ts'>): ZnxrEvent {
  return { id: randomBytes(8).toString('hex'), ts: new Date().toISOString(), ...e }
}

// #242: the CLI install (Go PreToolUse) and the Claude Code plugin (Node bundles, both Pre
// and Post) are two independent wirings, and Claude Code runs every matching hook — so with
// both active, one intercepted secret writes TWO rows: same token (tokenFor is a deterministic
// HMAC), same preview/field/project, ~100-150ms apart (measured on #242 — the second process's
// own hook startup latency). lib/wiring.ts's detectWiring() warns the user to disable one, but
// a warning does not stop the count from doubling before they read it. This is the actual
// invariant: one interception writes exactly one row, no matter how many wirings are active.
// Scoped to a short trailing window and the full event shape (minus id/ts) so it cannot
// suppress a second, later, genuinely-separate interception of the same secret value.
const DEDUP_WINDOW_MS = 5000
const DEDUP_TAIL_BYTES = 16384
const DEDUPED_EVENTS = new Set(['INTERCEPTED', 'OUTPUT_INTERCEPTED'])
const DEDUP_KEYS: (keyof ZnxrEvent)[] = [
  'event', 'tool', 'secretType', 'token', 'session', 'surface',
  'preview', 'secretLength', 'field', 'project', 'targetPath',
]

function dedupKey(e: ZnxrEvent): string {
  return DEDUP_KEYS.map(k => JSON.stringify(e[k] ?? null)).join('')
}

// Bounded read so a hook process (short-lived, latency-sensitive) never pays for the full
// history of an audit.jsonl that grows for the lifetime of the install — only the last
// DEDUP_TAIL_BYTES, comfortably more than the two rows a duplicate pair produces.
function readTailLines(maxBytes: number): string[] {
  let fd: number
  try { fd = fs.openSync(LOG, 'r') } catch { return [] }
  try {
    const size = fs.fstatSync(fd).size
    const start = Math.max(0, size - maxBytes)
    const buf = Buffer.alloc(size - start)
    fs.readSync(fd, buf, 0, buf.length, start)
    return buf.toString('utf8').split('\n').filter(Boolean)
  } catch {
    return []
  } finally {
    fs.closeSync(fd)
  }
}

function isRecentDuplicate(e: ZnxrEvent): boolean {
  if (!DEDUPED_EVENTS.has(e.event)) return false
  const key = dedupKey(e)
  const t = Date.parse(e.ts)
  for (const line of readTailLines(DEDUP_TAIL_BYTES)) {
    let prev: ZnxrEvent
    try { prev = JSON.parse(line) } catch { continue }
    if (dedupKey(prev) !== key) continue
    const dt = t - Date.parse(prev.ts)
    if (dt >= 0 && dt < DEDUP_WINDOW_MS) return true
  }
  return false
}

export function append(e: ZnxrEvent): void {
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 })
  if (isRecentDuplicate(e)) return
  fs.appendFileSync(LOG, JSON.stringify(e) + '\n', { mode: 0o600 })
}

export function readAll(): ZnxrEvent[] {
  try {
    return fs.readFileSync(LOG, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => { try { return JSON.parse(l) as ZnxrEvent } catch { return null } })
      .filter((x): x is ZnxrEvent => x !== null)
  } catch {
    return []
  }
}
