// #184: `zenux verify`'s "hook is wired" check used to be a bare substring test over the
// whole PreToolUse array — it never confirmed the matcher on the znxr-hook entry actually
// covers the tool being tested (Write). A matcher narrowed to e.g. "Bash" would still report
// PASS while real Write calls silently bypassed the gate. This exercises checkHookWired()
// directly against synthetic settings.local.json files — never the real one.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { checkHookWired } = require('../znxr-verify')

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

function writeSettings(dir: string, preToolUse: any[]): string {
  const p = path.join(dir, 'settings.local.json')
  fs.writeFileSync(p, JSON.stringify({ hooks: { PreToolUse: preToolUse } }))
  return p
}

function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-verify-wiring-'))

  // Regression case: matcher narrowed to "Bash" excludes Write. Command still contains
  // "znxr-hook", which is exactly what the old bare-substring check missed.
  const narrowed = writeSettings(dir, [
    { matcher: 'Bash', hooks: [{ type: 'command', command: 'node ~/.zenux/bin/znxr-hook.js' }] },
  ])
  const r1 = checkHookWired(narrowed, 'Write')
  check(r1.wired === false, 'matcher "Bash" (excludes Write) reports NOT wired for Write, not a false PASS')

  // Working case: the real default matcher must still report wired — no regression.
  const real = writeSettings(dir, [
    { matcher: 'Write|Edit|MultiEdit|Bash|WebFetch', hooks: [{ type: 'command', command: 'node ~/.zenux/bin/znxr-hook.js' }] },
  ])
  const r2 = checkHookWired(real, 'Write')
  check(r2.wired === true, 'the real default matcher (Write|Edit|MultiEdit|Bash|WebFetch) reports wired for Write')

  // A matcher that only PARTIALLY overlaps ("WriteFoo") must not false-match via substring —
  // the check must be an anchored full match, not `.includes`.
  const partial = writeSettings(dir, [
    { matcher: 'WriteFoo|Bash', hooks: [{ type: 'command', command: 'node ~/.zenux/bin/znxr-hook.js' }] },
  ])
  const r3 = checkHookWired(partial, 'Write')
  check(r3.wired === false, 'a matcher that only partially overlaps the tool name ("WriteFoo") is not treated as covering it')

  // '*' means "every tool" — must still report wired.
  const star = writeSettings(dir, [
    { matcher: '*', hooks: [{ type: 'command', command: 'node ~/.zenux/bin/znxr-hook.js' }] },
  ])
  const r4 = checkHookWired(star, 'Write')
  check(r4.wired === true, `matcher '*' covers every tool, including Write`)

  // A PostToolUse-only entry (znxr-post-hook) must not be mistaken for the PreToolUse gate,
  // and must not satisfy the substring "znxr-hook" carried inside "znxr-post-hook"-adjacent text.
  const postOnly = writeSettings(dir, [
    { matcher: 'Write|Edit|MultiEdit|Bash|WebFetch|Read', hooks: [{ type: 'command', command: 'node ~/.zenux/bin/znxr-post-hook.js' }] },
  ])
  const r5 = checkHookWired(postOnly, 'Write')
  check(r5.wired === false, 'a znxr-post-hook-only entry in PreToolUse is not treated as the wired pre-hook')

  // No settings file at all -> not wired, not a throw.
  const r6 = checkHookWired(path.join(dir, 'does-not-exist.json'), 'Write')
  check(r6.wired === false, 'a missing settings file reports NOT wired instead of throwing')

  fs.rmSync(dir, { recursive: true, force: true })

  console.log(`\n${fail === 0 ? 'PASS' : 'FAIL'} verify-wiring: ${pass} passed, ${fail} failed`)
  process.exit(fail === 0 ? 0 : 1)
}

main()
