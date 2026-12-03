// #472: the hook must be wired at user scope, or it protects exactly one project.
//
// Claude Code reads `.claude/settings.local.json` as the local settings of the project that
// directory belongs to. Installs that wrote ~/.claude/settings.local.json protected only a
// session whose project root was $HOME. zenux status and zenux verify read that same file, so
// they could report PROTECTED / PASS while a normal project had no hook.
//
// Reads the installer source rather than executing it. znxr-connect calls main() at import
// time and would rewrite the tester's real ~/.claude.
import * as fs from 'fs'
import * as path from 'path'

let pass = 0, fail = 0
const check = (cond: boolean, msg: string, detail = '') => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}${cond || !detail ? '' : ` — ${detail}`}`)
  cond ? pass++ : fail++
}

const read = (f: string) => fs.readFileSync(path.resolve(__dirname, '..', f), 'utf8')

{
  const src = read('znxr-connect.ts')
  const settingsLine = src.split('\n').find(l => /^const SETTINGS\s*=/.test(l)) ?? ''
  check(/'settings\.json'/.test(settingsLine),
    'connect wires user-scope settings.json, which covers every project',
    `SETTINGS is: ${settingsLine.trim() || '(not found)'}`)
  check(!/'settings\.local\.json'/.test(settingsLine),
    'connect does not wire settings.local.json, which covers only one project')
  check(/const LEGACY_SETTINGS\s*=.*'settings\.local\.json'/.test(src),
    'connect still knows the old location so it can migrate away from it')
  check(/unwireLegacy\s*\(\s*\)/.test(src),
    'connect strips the old wiring on install, so the two cannot both fire')
}

{
  const src = read('znxr-uninstall.ts')
  check(/'settings\.json'/.test(src) && /'settings\.local\.json'/.test(src),
    'uninstall clears the current and the old location')
}

{
  const src = read('znxr-verify.ts')
  check(/userScope/.test(src) && /legacyScope/.test(src),
    'verify distinguishes user scope from the old local scope')
  check(/one project/i.test(src),
    'verify explains the consequence when wiring is project-scoped')
  check(/user\.wired/.test(src),
    'verify fails unless the user-scope file is wired')
}

{
  const src = read('znxr-daemon.ts')
  const fn = src.slice(src.indexOf('function hookClients'))
  const body = fn.slice(0, fn.indexOf('\n}\n') + 3)
  check(/'settings\.json'/.test(body), 'daemon status reads user-scope settings.json')
  check(!/'settings\.local\.json'/.test(body),
    'daemon status does not treat settings.local.json as protection')
}

console.log(`\nwiring-scope: pass ${pass}  fail ${fail}`)
process.exit(fail === 0 ? 0 : 1)
