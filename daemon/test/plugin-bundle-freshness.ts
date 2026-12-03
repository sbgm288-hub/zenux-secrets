// The vendored plugin bundles must be built from the CURRENT daemon source (#202/#151).
//
// hooks/bin/*.js is a copy of the daemon, and copies rot silently. The bundles first
// vendored for #151 were built before #203, so `readStdin()` in them never cleared its
// timer: the plugin would have shipped the ~2.1s-per-tool-call stall that #204 had already
// removed from daemon/znxr-hook.ts. Nothing failed. The manifest was right, the tokenization
// was right, the suite was green — the bundle was just old.
//
// hook-latency.ts catches THAT specific regression by timing the bundle. This catches the
// general case: any daemon change that the bundles have not picked up. A detector fix in
// lib/patterns.ts, a vault fix in lib/vault.ts, a new entry in lib/hook-matchers.ts — all of
// them reach plugin users only after a rebuild, and until then the plugin quietly enforces an
// older policy than the CLI does.
//
// Mechanism: hooks/build.sh writes hooks/bin/SOURCES.sha256 — every source file esbuild
// pulled into the two entrypoints, with its hash, taken from esbuild's own --metafile (so the
// transitive set is discovered, never hand-listed). This recomputes those hashes from the
// working tree. Hashing SOURCES rather than byte-comparing the bundle keeps the check
// independent of esbuild's version, whose output formatting is not stable across releases —
// a byte-compare would pass here and fail on a machine with a different esbuild.
//
// Fix when this fails: `bash hooks/build.sh` and commit hooks/bin/.
import * as crypto from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import { Checker } from './_util'

const REPO_ROOT = path.resolve(__dirname, '../..')
const BIN = path.join(REPO_ROOT, 'hooks', 'bin')
const MANIFEST = path.join(BIN, 'SOURCES.sha256')

const sha256 = (buf: Buffer): string => crypto.createHash('sha256').update(buf).digest('hex')

export function run(): Checker {
  const c = new Checker()

  if (!fs.existsSync(BIN)) {
    c.info('hooks/bin/ not present on this branch - bundle freshness not checked here')
    return c
  }

  // The bundles themselves must exist, or hooks.json points at nothing and the plugin fails
  // open on install with no error (Claude Code hooks do not report a missing command).
  for (const f of ['znxr-hook.js', 'znxr-post-hook.js']) {
    c.ok(fs.existsSync(path.join(BIN, f)), `hooks/bin/${f} exists`)
  }

  c.ok(fs.existsSync(MANIFEST), 'hooks/bin/SOURCES.sha256 exists (written by hooks/build.sh)')
  if (!fs.existsSync(MANIFEST)) return c

  const lines = fs.readFileSync(MANIFEST, 'utf8').split('\n').filter(l => l.trim())
  c.ok(lines.length > 0, `SOURCES.sha256 lists ${lines.length} source files`)

  // Both entrypoints must appear, so a manifest written from a partial build cannot pass.
  for (const entry of ['daemon/znxr-hook.ts', 'daemon/znxr-post-hook.ts']) {
    c.ok(lines.some(l => l.endsWith(' ' + entry)), `SOURCES.sha256 covers ${entry}`)
  }

  const stale: string[] = []
  const missing: string[] = []
  for (const line of lines) {
    const m = line.match(/^([a-f0-9]{64})\s+(.+)$/)
    if (!m) { stale.push(`unparseable line: ${line}`); continue }
    const [, want, rel] = m
    const abs = path.join(REPO_ROOT, rel)
    if (!fs.existsSync(abs)) { missing.push(rel); continue }
    if (sha256(fs.readFileSync(abs)) !== want) stale.push(rel)
  }

  c.ok(missing.length === 0,
    `every file in SOURCES.sha256 still exists${missing.length ? ` - MISSING: ${missing.join(', ')}` : ''}`)
  c.ok(stale.length === 0,
    `hooks/bin/ is built from current source${stale.length
      ? ` - STALE, run 'bash hooks/build.sh' and commit: ${stale.join(', ')}`
      : ''}`)

  return c
}

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.pass} passed, ${c.fail} failed`)
  process.exit(c.fail === 0 ? 0 : 1)
}
