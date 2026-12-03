// Hook latency + stdin-timeout parity (#203).
//
// Every existing test asks "did the hook produce the right output". None of them asked
// "how long did it take to exit", so a bug that added ~2.1s to EVERY tool call sat in
// shipped bundles with a fully green suite. Measured before the fix:
//
//   GO         min=   3ms   med=   3ms
//   NODE-pre   min=2104ms   med=2127ms
//   NODE-post  min=2122ms   med=2129ms
//
// Cause: readStdin() set a timeout and never cleared it. A pending timer keeps Node's
// event loop alive, so the process could not exit until the timer fired, even though the
// hook had already written its answer. The correctness tests all passed the whole time -
// the output was right, it just arrived and then the process loitered.
//
// Two assertions, deliberately different in kind:
//   1. RUNTIME - execute the shipped bundle and measure wall clock. This is what a user
//      feels. It catches the bug no matter how it is reintroduced.
//   2. SOURCE - the .ts must clear or unref its timer. The runtime check only sees the
//      vendored bundle, which lags source until someone rebuilds; without this, a
//      reintroduction in .ts would pass until release day.
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker, j, rnd } from './_util'

const REPO_ROOT = path.resolve(__dirname, '../..')
const DAEMON = path.resolve(__dirname, '..')
const BUNDLES: Array<[string, string]> = [
  ['znxr-hook.js', path.join(REPO_ROOT, 'hooks', 'bin', 'znxr-hook.js')],
  ['znxr-post-hook.js', path.join(REPO_ROOT, 'hooks', 'bin', 'znxr-post-hook.js')],
]
const SOURCES: Array<[string, string]> = [
  ['znxr-hook.ts', path.join(DAEMON, 'znxr-hook.ts')],
  ['znxr-post-hook.ts', path.join(DAEMON, 'znxr-post-hook.ts')],
]

// Generous enough to absorb node startup (~90ms) and a loaded CI box, tight enough that
// the 2.1s regression cannot hide under it. The fixed hook measures ~105-150ms.
const BUDGET_MS = 1000
const REPS = 3

const key = () => j('s', 'k', '-ant-', 'api03-', rnd(30))

function timeBundle(bundle: string, payload: string): number {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-lat-'))
  try {
    const t0 = Date.now()
    spawnSync(process.execPath, [bundle], {
      input: payload,
      encoding: 'utf8',
      timeout: 30_000,
      maxBuffer: 64 * 1024 * 1024,
      // Auto-egress off: it stats the CA and is irrelevant to read latency.
      env: { ...process.env, ZENUX_DIR: dir, ZNXR_AUTO_EGRESS: '0' },
    })
    return Date.now() - t0
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }) } catch { /* best effort */ }
  }
}

export function run(): Checker {
  const c = new Checker()

  // 1. Runtime: the shipped bundles must exit promptly on an ordinary payload.
  for (const [name, bundle] of BUNDLES) {
    if (!fs.existsSync(bundle)) {
      c.info(`${name} not present on this branch - latency not measured here`)
      continue
    }
    const payload = JSON.stringify({
      tool_name: 'Write',
      tool_input: { file_path: '/tmp/x.env', content: 'KEY=' + key() },
      tool_response: { stdout: 'KEY=' + key() },
      session_id: 'latency',
    })
    // Min, not mean: one scheduler hiccup should not fail the gate, but the bug is a
    // FLOOR (the process cannot exit early), so it survives a min across reps.
    const best = Math.min(...Array.from({ length: REPS }, () => timeBundle(bundle, payload)))
    c.ok(best < BUDGET_MS, `${name} exits in ${best}ms (budget ${BUDGET_MS}ms)`)
  }

  // 2. Source: the timer must not be left pending, in either hook.
  for (const [name, file] of SOURCES) {
    const src = fs.readFileSync(file, 'utf8')
    const sets = /setTimeout\(/.test(src)
    const releases = /clearTimeout\(/.test(src) || /\.unref\(\)/.test(src)
    c.ok(!sets || releases,
      `${name} releases its stdin timer (clearTimeout/unref) instead of leaving it pending`)
  }

  // 3. Parity: both Node hooks must use the same stdin budget as the Go hook (#96 raised
  //    it to 8s; the Node path was left at 2s, failing open 4x sooner on the exact input
  //    #96 was about). Read from source rather than trusting a comment.
  const goSrc = fs.readFileSync(path.join(DAEMON, 'hook-go', 'main.go'), 'utf8')
  const goSecs = Number((goSrc.match(/stdinTimeout\s*=\s*(\d+)\s*\*\s*time\.Second/) || [])[1])
  c.ok(Number.isFinite(goSecs) && goSecs > 0, `Go stdin budget read from source (${goSecs}s)`)
  for (const [name, file] of SOURCES) {
    const src = fs.readFileSync(file, 'utf8')
    const ms = Number((src.match(/STDIN_TIMEOUT_MS\s*=\s*(\d+)/) || [])[1])
    c.ok(ms === goSecs * 1000,
      `${name} stdin budget is ${ms}ms, matching the Go hook's ${goSecs * 1000}ms (#96)`)
  }

  // 4. A timeout must be auditable as a TIMEOUT, not misreported as malformed JSON.
  //    Before #203 the Node hook resolved with partial data, which then failed JSON.parse,
  //    so a slow-stream bypass was indistinguishable in the audit from a client bug.
  const preSrc = fs.readFileSync(path.join(DAEMON, 'znxr-hook.ts'), 'utf8')
  c.ok(/timed out/.test(preSrc) && /timedOut/.test(preSrc),
    'znxr-hook.ts audits a stdin timeout under its own reason, not as invalid JSON')

  return c
}

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.pass} passed, ${c.fail} failed`)
  process.exit(c.fail === 0 ? 0 : 1)
}
