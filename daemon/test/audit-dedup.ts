// #242: one interception must produce exactly one audit row, no matter how many install
// wirings are active. Two independent hook processes (Go CLI PreToolUse + Node plugin
// PreToolUse, or CLI Node PostToolUse + plugin Node PostToolUse — byte-identical bundles)
// can both fire for the same tool call, each finding the same secret independently and each
// writing its own INTERCEPTED/OUTPUT_INTERCEPTED row with the same deterministic token.
//
// Unit part exercises lib/audit.ts's append() dedup directly. End-to-end part drives the REAL
// Go binary and the REAL Node hook sources against the SAME payload — the exact scenario
// measured on #242 — and asserts audit.jsonl gains exactly one row per secret, not two.
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker, j, rnd } from './_util'
import { spawnTs } from './_tsnode'

const key = () => j('s', 'k', '-ant-', 'api03-', rnd(30))

function freshDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-audit-dedup-'))
  process.env.ZENUX_DIR = dir
  for (const k of Object.keys(require.cache)) {
    if (/lib[\\/]audit\.(ts|js)$/.test(k)) delete require.cache[k]
  }
  return dir
}

function buildGoHook(dir: string): string | null {
  if (spawnSync('go', ['version'], { encoding: 'utf8' }).status !== 0) return null
  const out = path.join(dir, 'znxr-hook-bin')
  const r = spawnSync('go', ['build', '-o', out, '.'],
    { cwd: path.resolve(__dirname, '..', 'hook-go'), encoding: 'utf8' })
  return r.status === 0 ? out : null
}

function runGoHook(bin: string, dir: string, payload: object): string {
  const r = spawnSync(bin, {
    input: JSON.stringify(payload), encoding: 'utf8',
    env: { ...process.env, ZENUX_DIR: dir, ZNXR_AUTO_EGRESS: '0' },
  })
  return r.stdout || ''
}

const PRE = path.resolve(__dirname, '../znxr-hook.ts')
const POST = path.resolve(__dirname, '../znxr-post-hook.ts')

export function run(): Checker {
  const c = new Checker()

  // ── unit: append() itself ───────────────────────────────────────────────────
  {
    const dir = freshDir()
    const { append, newEvent, readAll } = require('../lib/audit')

    const tok = 'ZNXR_' + rnd(24).toLowerCase()
    const shared = { event: 'INTERCEPTED', tool: 'Write', secretType: 'Anthropic API Key', token: tok,
      session: 's1', surface: 'cli', preview: 'sk-a…' + rnd(4), secretLength: 45, field: 'content', project: 'p' }

    append(newEvent({ ...shared }))
    append(newEvent({ ...shared })) // second wiring, same interception, ~ms later
    c.ok(readAll().filter((e: any) => e.token === tok).length === 1,
      'a second identical INTERCEPTED row within the dedup window is dropped')

    const tok2 = 'ZNXR_' + rnd(24).toLowerCase()
    append(newEvent({ ...shared, token: tok2 }))
    append(newEvent({ ...shared, token: tok2, session: 's2' }))
    c.ok(readAll().filter((e: any) => e.token === tok2).length === 2,
      'a different session is NOT treated as a duplicate — genuinely separate interception kept')

    const tok3 = 'ZNXR_' + rnd(24).toLowerCase()
    append(newEvent({ event: 'HOOK_ERROR', tool: 'hook', surface: 'cli', meta: 'x', token: tok3 } as any))
    append(newEvent({ event: 'HOOK_ERROR', tool: 'hook', surface: 'cli', meta: 'x', token: tok3 } as any))
    c.ok(readAll().filter((e: any) => e.token === tok3).length === 2,
      'dedup is scoped to INTERCEPTED/OUTPUT_INTERCEPTED — an unrelated event type is never dropped')

    // Outside the window: fabricate a stale prior row (well past DEDUP_WINDOW_MS) and confirm
    // a fresh, otherwise-identical row is NOT treated as a duplicate of it.
    const tok4 = 'ZNXR_' + rnd(24).toLowerCase()
    const stale = { ...newEvent({ ...shared, token: tok4 }), ts: new Date(Date.now() - 60_000).toISOString() }
    fs.appendFileSync(path.join(dir, 'audit.jsonl'), JSON.stringify(stale) + '\n')
    append(newEvent({ ...shared, token: tok4 }))
    c.ok(readAll().filter((e: any) => e.token === tok4).length === 2,
      'a matching row from outside the dedup window is not deduped against (no false suppression across sessions/time)')
  }

  // ── end-to-end: real Go binary + real Node hook, same tool call, PreToolUse ──
  {
    const dir = freshDir()
    const goBin = buildGoHook(dir)
    if (!goBin) {
      c.note(true, 'Go toolchain unavailable in this environment — skipped the Go+Node cross-wiring proof')
    } else {
      const { readAll } = require('../lib/audit')
      const secret = key()
      const payload = {
        tool_name: 'Write', session_id: 'e2e-pre', cwd: '/tmp/p',
        tool_input: { file_path: '/tmp/p/.env', content: `KEY=${secret}` },
      }
      runGoHook(goBin, dir, payload)                        // wiring 1: CLI (Go)
      spawnTs(PRE, { input: JSON.stringify(payload), encoding: 'utf8', env: { ...process.env, ZENUX_DIR: dir, ZNXR_AUTO_EGRESS: '0' } }) // wiring 2: plugin (Node)

      const rows = readAll().filter((e: any) => e.event === 'INTERCEPTED')
      c.ok(rows.length === 1, `both wirings firing for one secret write exactly one INTERCEPTED row (got ${rows.length})`)
    }
  }

  // ── end-to-end: the two PostToolUse bundles are byte-identical, so this also covers the
  //    plugin-vs-plugin case (both installs run the SAME source) ─────────────────────────
  {
    const dir = freshDir()
    const { readAll } = require('../lib/audit')
    const secret = key()
    const payload = { tool_name: 'Bash', session_id: 'e2e-post', cwd: '/tmp/p', tool_output: `token=${secret}` }
    const env = { ...process.env, ZENUX_DIR: dir, ZNXR_AUTO_EGRESS: '0' }
    spawnTs(POST, { input: JSON.stringify(payload), encoding: 'utf8', env }) // wiring 1
    spawnTs(POST, { input: JSON.stringify(payload), encoding: 'utf8', env }) // wiring 2 (identical bundle)

    const rows = readAll().filter((e: any) => e.event === 'OUTPUT_INTERCEPTED')
    c.ok(rows.length === 1, `both PostToolUse wirings firing for one leaked secret write exactly one OUTPUT_INTERCEPTED row (got ${rows.length})`)
  }

  return c
}

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.pass} passed, ${c.fail} failed${c.soft ? `, ${c.soft} soft` : ''}`)
  process.exit(c.fail === 0 ? 0 : 1)
}
