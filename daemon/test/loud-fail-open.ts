// #205 / #207 — a fail-open must never be silent, and must never be a silent KILL.
//
// Two defects with one shape. The hook fails open on paths where it cannot scan, which is the
// right call (blocking the agent over a Zenux bug is how a gate gets uninstalled, #266). What
// was wrong is that the user was not told:
//
//   #205  a payload nested past Go's JSON limit fails to parse. The raw credential proceeds to
//         the tool and the output was byte-identical to a clean scan. `failOpen` warned in-session
//         ONLY when the audit write also failed — so the loudest signal fired on the rarest case
//         and silence covered the one an attacker triggers on demand.
//
//   #207  the scan is linear at ~0.35 ms/KB (measured). A large enough payload exhausts the host's
//         hook budget and the process is KILLED mid-scan: no output, no audit row, no warning.
//         Nothing survives to say it happened.
//
// Both now emit on two independent channels: the audit row is durable but needs a writable
// ~/.zenux, and `systemMessage` is rendered by Claude Code itself and needs no filesystem.
// Neither alone survives every failure this reports — which is why it is both, always.
//
// What deliberately did NOT change: these still fail OPEN. The call proceeds. #205 and #207
// remain open as detection gaps; this closes the silence, not the bypass.

import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker } from './_util'

export function run(): Checker {
  const c = new Checker()
  const goBin = path.resolve(__dirname, '..', 'hook-go', 'hook')
  const tsHook = path.resolve(__dirname, '..', 'znxr-hook.ts')

  interface Impl { name: string; run: (payload: string, dir: string) => string }
  const impls: Impl[] = []
  if (fs.existsSync(goBin)) {
    impls.push({ name: 'go', run: (p, d) => spawnSync(goBin, { input: p, encoding: 'utf8',
      env: { ...process.env, ZENUX_DIR: d }, maxBuffer: 64 * 1024 * 1024 }).stdout || '' })
  }
  impls.push({ name: 'ts', run: (p, d) => spawnSync('npx', ['tsx', tsHook], { input: p, encoding: 'utf8',
    env: { ...process.env, ZENUX_DIR: d }, maxBuffer: 64 * 1024 * 1024 }).stdout || '' })

  const parse = (out: string): any => { try { return JSON.parse(out) } catch { return null } }

  for (const impl of impls) {
    // #205: unparseable input, with a WRITABLE audit — the case that used to be silent.
    {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-loud-'))
      const out = impl.run('{not json at all', dir)
      const j = parse(out)
      c.ok(typeof j?.systemMessage === 'string' && j.systemMessage.length > 0,
        `${impl.name}: unparseable input warns the user in-session`)
      c.ok(fs.existsSync(path.join(dir, 'audit.jsonl')),
        `${impl.name}: and records it durably in the audit`)
      c.ok(j?.hookSpecificOutput === undefined,
        `${impl.name}: still fails OPEN — no deny, no rewrite proposed`)
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // #205's actual trigger: nesting past the JSON depth limit, not hand-written garbage.
    {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-loud-'))
      const depth = 12000
      const payload = `{"session_id":"c","tool_name":"Bash","tool_input":`
        + '{"n":'.repeat(depth) + '{"command":"echo hi"}' + '}'.repeat(depth) + `,"cwd":"/tmp"}`
      const j = parse(impl.run(payload, dir))
      c.ok(typeof j?.systemMessage === 'string',
        `${impl.name}: a payload nested past the parser limit is not silent`)
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // #207: above the scan ceiling, decline loudly instead of risking a silent kill.
    {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-loud-'))
      const big = 'a'.repeat(22 * 1024 * 1024)
      const j = parse(impl.run(JSON.stringify({
        session_id: 'c', tool_name: 'Bash', tool_input: { command: `echo ${big}` }, cwd: '/tmp',
      }), dir))
      c.ok(typeof j?.systemMessage === 'string' && /scan budget/.test(j.systemMessage),
        `${impl.name}: an oversized payload is declined loudly, naming the budget`)
      c.ok(j?.hookSpecificOutput === undefined,
        `${impl.name}: oversized still fails OPEN rather than blocking the user`)
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // The control, and it is the important one: a NORMAL call must stay completely silent, or
    // the warning becomes noise and gets ignored — which reproduces the original bug by a
    // different route.
    {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-loud-'))
      const out = impl.run(JSON.stringify({
        session_id: 'c', tool_name: 'Bash', tool_input: { command: 'echo hello' }, cwd: '/tmp',
      }), dir)
      c.ok(out.trim() === '{}', `${impl.name}: CONTROL — a healthy call says nothing (got ${out.trim().slice(0, 40)})`)
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // Just under the ceiling must still be scanned, or the fix would have quietly turned a
    // performance problem into a coverage hole.
    {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-loud-'))
      const j = parse(impl.run(JSON.stringify({
        session_id: 'c', tool_name: 'Bash', tool_input: { command: `echo ${'b'.repeat(1024 * 1024)}` }, cwd: '/tmp',
      }), dir))
      c.ok(j === null || !/scan budget/.test(j?.systemMessage || ''),
        `${impl.name}: a 1MB payload is still scanned, not declined`)
      fs.rmSync(dir, { recursive: true, force: true })
    }
  }

  c.note(!impls.some(i => i.name === 'go'),
    'the Go runtime was exercised (absent binary = half the coverage, silently)')
  return c
}
