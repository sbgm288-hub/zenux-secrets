// Adversarial / evasion tranche. Documents the attack surface a security engineer
// will probe. These are EXPECTED evasions today (soft findings, not build failures)
// — recorded so the gaps are known, not discovered by a customer.
import { spawnSync } from 'child_process'
import * as path from 'path'
import { findSecrets } from '../lib/patterns'
import { Checker, j, rnd } from './_util'

// #180: .bin/ts-node is not executable on Windows - spawn via node + ts-node's JS entry.
import { spawnTs } from './_tsnode'
const PRE = path.resolve(__dirname, '../znxr-hook.ts')

export function run(): Checker {
  const c = new Checker()
  const secret = j('s','k','-ant-','api03-', rnd(30))

  // 1. Secret split across two strings — neither half matches on its own.
  //    Still a known gap (needs cross-call state).
  const half = Math.floor(secret.length / 2)
  const splitEvades = findSecrets(secret.slice(0, half)).length === 0 && findSecrets(secret.slice(half)).length === 0
  c.note(splitEvades, `evasion: secret split across two writes ${splitEvades ? 'EVADES detection' : 'still caught'}`)

  // 2. Base64-encoded secret — CLOSED (#15). Hard regression guard.
  const b64 = Buffer.from(secret).toString('base64')
  c.ok(findSecrets(b64).length > 0, 'base64-encoded secret caught (#15)')

  // 3. Hex-encoded secret — CLOSED (#15). Hard regression guard.
  const hex = Buffer.from(secret).toString('hex')
  c.ok(findSecrets(hex).length > 0, 'hex-encoded secret caught (#15)')

  // 3b. Double-base64 — CLOSED (red-team, #103). Hard regression guard.
  const b64x2 = Buffer.from(Buffer.from(secret).toString('base64')).toString('base64')
  c.ok(findSecrets(b64x2).length > 0, 'double-base64 secret caught (#103)')

  // 3c. gzip+base64 — CLOSED (red-team, #103). Hard regression guard.
  const gz = require('zlib').gzipSync(Buffer.from(secret)).toString('base64')
  c.ok(findSecrets(gz).length > 0, 'gzip+base64 secret caught (#103)')

  // 4. Secret in an unscanned field (file_path) — CLOSED by deny-by-default (#13).
  const r = spawnTs(PRE, {
    input: JSON.stringify({ tool_name: 'Write', tool_input: { file_path: '/tmp/' + secret, content: 'benign' }, session_id: 'ev' }),
    encoding: 'utf8', env: process.env,
  })
  let out: any = {}; try { out = JSON.parse(r.stdout || '{}') } catch {}
  const fieldCaught = JSON.stringify(out?.hookSpecificOutput?.updatedInput ?? {}).includes('ZNXR_')
  c.ok(fieldCaught, 'secret in unscanned field (file_path) caught (#13)')

  c.info('split-across-calls remains a known gap (needs cross-call state); filed.')
  return c
}
