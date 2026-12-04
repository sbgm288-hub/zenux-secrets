// End-to-end hook validation in isolation.
// Feeds a realistic Claude PreToolUse payload (fake secret assembled at runtime)
// into znxr-hook.ts and asserts: the secret is gone from updatedInput, replaced
// by a ZNXR_ token, and a true INTERCEPTED event landed in the audit log.
// Run: ZENUX_DIR=/tmp/znxr-test2 npx ts-node --transpile-only validate-hook.ts

import { spawnSync } from 'child_process'
import * as path from 'path'
import { readAll } from './lib/audit'

const j = (...p: string[]) => p.join('')
const secret = j('s', 'k', '-', 'ant', '-', 'api03-', 'FAKEdeadbeef0123456789ABCDEFghij')

const payload = JSON.stringify({
  session_id: 'test-session',
  tool_name: 'Bash',
  tool_input: { command: `curl -H "Authorization: Bearer ${secret}" https://api.anthropic.com/v1/messages` },
})

const hook = path.resolve(__dirname, 'znxr-hook.ts')
const tsnode = path.resolve(__dirname, 'node_modules/.bin/ts-node')
const r = spawnSync(tsnode, ['--transpile-only', hook], { input: payload, encoding: 'utf8' })

let pass = 0, fail = 0
const ok = (c: boolean, m: string) => { c ? pass++ : fail++; console.log(`${c ? 'PASS' : 'FAIL'}  ${m}`) }

console.log('hook stdout:', r.stdout.trim())
let out: any = {}
try { out = JSON.parse(r.stdout) } catch {}

const updated = out?.hookSpecificOutput?.updatedInput?.command ?? ''
ok(out?.hookSpecificOutput?.hookEventName === 'PreToolUse', 'returns PreToolUse hookSpecificOutput')
// The failure posture changed on 2026-08-15 (#301, merged in #303): a call carrying a
// recognized credential the vault cannot seal is DENIED. This script exercises the healthy
// path, where a credential IS sealed, so the decision here is still 'allow' — but the old
// wording asserted a product-wide 'never blocks' that is no longer true. ROADMAP T1-2 names
// this line as the compatibility break to land deliberately.
ok(out?.hookSpecificOutput?.permissionDecision === undefined, 'leaves the decision to the user\'s permission rules (no auto-allow)')
ok(typeof updated === 'string' && updated.includes('ZNXR_'), 'updatedInput.command contains a ZNXR_ token')
ok(typeof updated === 'string' && !updated.includes(secret), 'real secret is GONE from updatedInput')

const events = readAll().filter(e => e.event === 'INTERCEPTED')
ok(events.length >= 1, 'an INTERCEPTED event was recorded')
ok(events.some(e => e.secretType === 'Anthropic API Key' && e.tool === 'Bash'), 'event has true secretType + tool')
const evStr = JSON.stringify(events)
ok(!evStr.includes(secret), 'audit log never stores the raw secret (token only)')

console.log(`\n${pass} passed, ${fail} failed`)
process.exit(fail ? 1 : 0)
