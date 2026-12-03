// Isolated proof of znxr-uninstall.ts: runs it under a throwaway HOME + ZENUX_DIR so
// it cannot touch the real machine. Asserts the Zenux hooks are removed, a user's own
// hook is preserved, and CA removal never auto-sudos (it isn't trusted in this fake env).

import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { spawnTs } from './_tsnode'

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-uninst-home-'))
const claudeDir = path.join(home, '.claude')
fs.mkdirSync(claudeDir, { recursive: true })
const settings = path.join(claudeDir, 'settings.json')
const legacySettings = path.join(claudeDir, 'settings.local.json')
const codexDir = path.join(home, '.codex')
fs.mkdirSync(codexDir, { recursive: true })
const codexHooks = path.join(codexDir, 'hooks.json')

const userHook = { matcher: 'Bash', hooks: [{ type: 'command', command: 'node /opt/mytool/audit.js' }] }
const zenuxPre = { matcher: 'Write|Edit|MultiEdit|Bash|WebFetch', hooks: [{ type: 'command', command: 'node ~/.zenux/bin/znxr-hook.js' }] }
const zenuxPost = { matcher: 'Read', hooks: [{ type: 'command', command: 'node ~/.zenux/bin/znxr-post-hook.js' }] }
const claudePayload = JSON.stringify({
  someOtherSetting: true,
  hooks: { PreToolUse: [userHook, zenuxPre], PostToolUse: [zenuxPost] },
}, null, 2)
fs.writeFileSync(settings, claudePayload)
fs.writeFileSync(legacySettings, claudePayload)
fs.writeFileSync(codexHooks, JSON.stringify({
  description: 'keep me',
  hooks: { PreToolUse: [userHook, zenuxPre], PostToolUse: [zenuxPost] },
}, null, 2))

// The child env. HOME alone is NOT enough: Node's os.homedir() reads USERPROFILE on
// Windows and ignores HOME entirely, so a HOME-only override sent this test at the
// REAL ~/.claude/settings.local.json and uninstalled Zenux from the tester's own
// machine - silently, because the uninstaller is doing exactly its job (#180).
// ZNXR_SKIP_SERVICE: `systemctl --user` ignores $HOME and would otherwise stop the
// tester's REAL daemon. The service path runs for real only on an actual uninstall;
// here we validate hook + CA + pid teardown in isolation.
const childEnv = {
  ...process.env,
  HOME: home,
  USERPROFILE: home,
  HOMEDRIVE: path.parse(home).root.replace(/\\$/, ''),
  HOMEPATH: home.slice(path.parse(home).root.length - 1),
  ZENUX_DIR: path.join(home, '.zenux'),
  ZNXR_SKIP_SERVICE: '1',
}

// PROVE the isolation before running anything destructive. A test that removes hooks
// must never take the operator's word for which home it is pointed at - it asks the
// child, with the exact env it is about to use, and refuses to continue on a mismatch.
const probe = spawnSync(process.execPath, ['-e', 'process.stdout.write(require("os").homedir())'],
  { encoding: 'utf8', env: childEnv })
const childHome = (probe.stdout || '').trim()
if (path.resolve(childHome) !== path.resolve(home)) {
  console.error('FAIL  isolation check: child os.homedir() is not the temp home')
  console.error(`      expected ${home}`)
  console.error(`      got      ${childHome || '(nothing)'}`)
  console.error('      REFUSING to run the uninstaller - it would modify the real machine.')
  process.exit(1)
}

const r = spawnTs(path.join(__dirname, '..', 'znxr-uninstall.ts'), {
  encoding: 'utf8',
  env: childEnv,
})

const after = JSON.parse(fs.readFileSync(settings, 'utf8'))
const pre = after.hooks?.PreToolUse || []
const post = after.hooks?.PostToolUse
const afterLegacy = JSON.parse(fs.readFileSync(legacySettings, 'utf8'))
const legacyPre = afterLegacy.hooks?.PreToolUse || []
const codexAfter = JSON.parse(fs.readFileSync(codexHooks, 'utf8'))
const codexPre = codexAfter.hooks?.PreToolUse || []

const checks: [string, boolean][] = [
  ['exited 0', r.status === 0],
  ["user's own hook preserved", pre.some((e: any) => e.hooks[0].command.includes('mytool'))],
  ['Zenux pre-hook removed', !pre.some((e: any) => /znxr-hook/.test(e.hooks[0].command))],
  ['Zenux post-hook removed (empty array dropped)', post === undefined],
  ['unrelated settings untouched', after.someOtherSetting === true],
  ['old settings.local.json also lost its Zenux hooks', !legacyPre.some((e: any) => /znxr-hook/.test(e.hooks[0].command))],
  ["old settings.local.json kept the user's hook", legacyPre.some((e: any) => e.hooks[0].command.includes('mytool'))],
  ["Codex user's own hook preserved", codexPre.some((e: any) => e.hooks[0].command.includes('mytool'))],
  ['Zenux Codex hooks removed', !JSON.stringify(codexAfter.hooks || {}).includes('znxr-hook')],
  ['unrelated Codex metadata untouched', codexAfter.description === 'keep me'],
  ['reported CA removal (not trusted here)', /not in the system trust store|not trusted/i.test(r.stdout)],
  ['no raw auto-sudo run', !/Auto-removal failed/.test(r.stdout)],
]

// Purge proof: build the real standalone recovery/uninstall bundles into the isolated
// install directory, run --purge from there, and prove the printed recovery path survives.
// Never point --purge at the source tree: an uninstaller correctly removes __dirname.
const installBin = path.join(childEnv.ZENUX_DIR, 'bin')
fs.mkdirSync(installBin, { recursive: true })
const esbuild = path.join(__dirname, '..', 'node_modules', '.bin', process.platform === 'win32' ? 'esbuild.cmd' : 'esbuild')
for (const name of ['znxr-uninstall', 'znxr-restore']) {
  const built = spawnSync(esbuild, [path.join(__dirname, '..', `${name}.ts`), '--bundle', '--platform=node', '--format=cjs', `--outfile=${path.join(installBin, `${name}.js`)}`],
    { encoding: 'utf8', env: childEnv })
  if (built.status !== 0) {
    console.error(`FAIL  could not build isolated ${name}: ${built.stderr}`)
    fs.rmSync(home, { recursive: true, force: true })
    process.exit(1)
  }
}
const purgeRun = spawnSync(process.execPath, [path.join(installBin, 'znxr-uninstall.js'), '--purge'], {
  encoding: 'utf8', env: childEnv,
})
const recoveryRestore = path.join(childEnv.ZENUX_DIR, 'recovery', 'znxr-restore.js')
const recoveryUninstall = path.join(childEnv.ZENUX_DIR, 'recovery', 'znxr-uninstall.js')
const recoveryProbe = spawnSync(process.execPath, [recoveryRestore, '--list'], { encoding: 'utf8', env: childEnv })
checks.push(
  ['--purge exited 0', purgeRun.status === 0],
  ['--purge removed only the installed bin', !fs.existsSync(installBin)],
  ['restore recovery tool survives purge', fs.existsSync(recoveryRestore)],
  ['uninstall recovery tool survives purge', fs.existsSync(recoveryUninstall)],
  ['printed restore instruction points to surviving tool', purgeRun.stdout.includes(`node ${recoveryRestore} <file>`) ],
  ['printed wipe instruction points to surviving tool', purgeRun.stdout.includes(`node ${recoveryUninstall} --wipe-vault`) ],
  ['surviving restore tool is runnable', recoveryProbe.status === 0],
)
let pass = 0
for (const [name, ok] of checks) { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`); if (ok) pass++ }
console.log(`\n${pass}/${checks.length} passed`)
if (pass !== checks.length) console.log('--- stdout ---\n' + r.stdout + '\n--- stderr ---\n' + r.stderr)
fs.rmSync(home, { recursive: true, force: true })
process.exit(pass === checks.length ? 0 : 1)
