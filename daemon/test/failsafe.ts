// Fail-safe tranche. The hook must NEVER crash the agent and NEVER silently drop a
// known secret. We feed malformed / empty / oversized / incomplete payloads and
// assert: exit 0, valid JSON out, and that a real secret in a (large but valid)
// payload is still tokenized — i.e. no silent fail-open on a secret.
import { spawnSync } from 'child_process'
import * as path from 'path'
import { Checker, j, rnd } from './_util'
import { readAll } from '../lib/audit'

// #180: .bin/ts-node is not executable on Windows - spawn via node + ts-node's JS entry.
import { spawnTs } from './_tsnode'
const PRE = path.resolve(__dirname, '../znxr-hook.ts')

function fireRaw(input: string): { status: number | null; ok: boolean; out: any } {
  const r = spawnTs(PRE, { input, encoding: 'utf8', env: process.env })
  let out: any = null, parseable = false
  try { out = JSON.parse(r.stdout || ''); parseable = true } catch {}
  return { status: r.status, ok: parseable, out }
}

export function run(): Checker {
  const c = new Checker()

  let r = fireRaw('{ not valid json')
  c.ok(r.status === 0 && r.ok, 'malformed JSON: exits 0 with valid JSON (never throws)')
  // #109: fail-open must NOT be fail-silent — the degraded call is recorded so the blind
  // spot is visible in the audit/dashboard rather than passing raw secrets unseen.
  c.ok(readAll().some(e => e.event === 'HOOK_ERROR'), 'malformed JSON also emits a HOOK_ERROR audit event (fail-open is visible, #109)')

  r = fireRaw('')
  c.ok(r.status === 0 && r.ok, 'empty stdin: exits 0 with valid JSON')

  r = fireRaw(JSON.stringify({ tool_name: 'Write' }))   // missing tool_input
  c.ok(r.status === 0 && r.ok, 'missing tool_input: exits 0 with valid JSON')

  // Oversized payload with a real secret near the end — must still be caught.
  const secret = j('s','k','-ant-','api03-', rnd(30))
  const big = 'x'.repeat(200_000) + ' ' + secret
  r = fireRaw(JSON.stringify({ tool_name: 'Write', tool_input: { content: big }, session_id: 'fs' }))
  const updated = r.out?.hookSpecificOutput?.updatedInput?.content ?? ''
  c.ok(r.status === 0 && updated.includes('ZNXR_') && !updated.includes(secret),
    'oversized payload (200KB): secret still tokenized — no silent drop')

  return c
}
