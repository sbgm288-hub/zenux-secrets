// Zenux uninstaller — the reverse of znxr-connect.ts. Run by apps/installer/uninstall.sh.
// Stops + disables the daemon's autostart, kills any manual daemon, removes ONLY the
// Zenux hook entries (your other hooks are preserved), and removes the local CA from the
// system trust store. Trusting/untrusting a root CA is privileged and high-blast-radius,
// so CA removal NEVER auto-sudos: if elevation is needed we print the exact command to run.
// Pure Node, no dependencies. Leaves ~/.zenux/ data in place (delete it manually to wipe
// the vault + audit log); --purge also removes the installed bundle dir.

import * as fs from 'fs'
import * as path from 'path'
import * as os from 'os'
import { spawnSync } from 'child_process'
import { uninstallCA } from './lib/ca'
import { stopRecordedDaemon } from './lib/daemon-pid'

const HOME = os.homedir()
const BIN = __dirname
const ZENUX_DIR = process.env.ZENUX_DIR || path.join(HOME, '.zenux')
// #472: current installs wire user-scope settings.json. Older installs used
// settings.local.json. Clear both, or an upgraded machine keeps firing from the old file.
const SETTINGS = path.join(HOME, '.claude', 'settings.json')
const LEGACY_SETTINGS = path.join(HOME, '.claude', 'settings.local.json')
const CODEX_HOOKS = path.join(HOME, '.codex', 'hooks.json')

const isZenux = (e: any): boolean =>
  Array.isArray(e?.hooks) &&
  e.hooks.some((h: any) => typeof h?.command === 'string' && /znxr-(post-|prompt-)?hook(\.(js|ts))?\b/.test(h.command))

function run(cmd: string, args: string[]): boolean {
  try { return spawnSync(cmd, args, { stdio: 'ignore', env: process.env }).status === 0 } catch { return false }
}
function hasCmd(cmd: string): boolean { return run('sh', ['-c', `command -v ${cmd} >/dev/null 2>&1`]) }

// Remove only our own hook entries; keep the rest of the user's config. UserPromptSubmit is
// in the list because #194 wires one — an uninstall that left it behind would keep blocking
// the user's pasted credentials after they removed the product.
function unwireHooksAt(file: string): boolean {
  let s: any
  try { s = JSON.parse(fs.readFileSync(file, 'utf8')) } catch { return false }
  if (!s || typeof s !== 'object' || !s.hooks) return false
  let changed = false
  for (const k of ['PreToolUse', 'PostToolUse', 'UserPromptSubmit'] as const) {
    if (Array.isArray(s.hooks[k])) {
      const kept = s.hooks[k].filter((e: any) => !isZenux(e))
      if (kept.length !== s.hooks[k].length) changed = true
      if (kept.length) s.hooks[k] = kept; else delete s.hooks[k]
    }
  }
  if (s.hooks && Object.keys(s.hooks).length === 0) delete s.hooks
  if (changed) fs.writeFileSync(file, JSON.stringify(s, null, 2) + '\n')
  return changed
}

function preserveRecoveryTools(): { restore: string; uninstall: string } {
  const recovery = path.join(ZENUX_DIR, 'recovery')
  const restore = path.join(recovery, 'znxr-restore.js')
  const uninstall = path.join(recovery, 'znxr-uninstall.js')
  for (const src of [path.join(BIN, 'znxr-restore.js'), path.join(BIN, 'znxr-uninstall.js')]) {
    if (!fs.existsSync(src)) throw new Error(`recovery tool missing from installed bundle: ${src}`)
  }
  fs.mkdirSync(recovery, { recursive: true, mode: 0o700 })
  fs.chmodSync(recovery, 0o700)
  fs.copyFileSync(path.join(BIN, 'znxr-restore.js'), restore)
  fs.copyFileSync(path.join(BIN, 'znxr-uninstall.js'), uninstall)
  fs.chmodSync(restore, 0o600)
  fs.chmodSync(uninstall, 0o600)
  return { restore, uninstall }
}

// #263: install.ps1 puts zenux.cmd in ~/.zenux/cli and that folder on the USER Path. Take
// both off with the same helper the installer used. Must run before --purge removes BIN.
// When this uninstall was started BY zenux.cmd (it sets ZENUX_VIA_SHIM), deleting the shim
// here would make cmd fail to read its next line ("The batch file cannot be found"), so
// leave a marker instead: the shim removes its own folder as the last thing it does.
function removeWindowsCli(): void {
  const cliDir = path.join(ZENUX_DIR, 'cli')
  const tool = path.join(BIN, 'zenux-path.ps1')
  if (fs.existsSync(tool)) {
    const r = spawnSync('powershell', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', tool,
      '-Action', 'remove', '-Entry', cliDir], { encoding: 'utf8' })
    console.log(r.status === 0
      ? `[zenux] removed ${cliDir} from your user PATH`
      : `[zenux] could not update your user PATH; remove ${cliDir} from it by hand`)
  }
  if (process.env.ZENUX_VIA_SHIM === '1' && fs.existsSync(cliDir)) {
    try { fs.writeFileSync(path.join(cliDir, 'uninstalled'), '') } catch { /* ignore */ }
    return
  }
  try { fs.rmSync(cliDir, { recursive: true, force: true }) } catch { /* ignore */ }
}

function stopDaemon(): void {
  // ZNXR_SKIP_SERVICE=1 skips the OS service-manager teardown. `systemctl --user`
  // targets the real per-user manager regardless of $HOME, so the isolated test
  // (and the deploy gate that runs it) MUST set this or it would stop the tester's
  // own daemon. Real uninstalls leave it unset and tear the service down for real.
  const skipService = process.env.ZNXR_SKIP_SERVICE === '1'
  // systemd --user
  if (!skipService && os.platform() === 'linux' && hasCmd('systemctl')) {
    run('systemctl', ['--user', 'stop', 'zenux-daemon.service'])
    run('systemctl', ['--user', 'disable', 'zenux-daemon.service'])
    const unit = path.join(HOME, '.config', 'systemd', 'user', 'zenux-daemon.service')
    try { fs.rmSync(unit, { force: true }) } catch { /* ignore */ }
    run('systemctl', ['--user', 'daemon-reload'])
  }
  // launchd
  if (!skipService && os.platform() === 'darwin' && hasCmd('launchctl')) {
    const plist = path.join(HOME, 'Library', 'LaunchAgents', 'com.zenux.daemon.plist')
    run('launchctl', ['unload', plist])
    try { fs.rmSync(plist, { force: true }) } catch { /* ignore */ }
  }
  // manual detached process — #183: only signaled if the recorded pid is verifiably
  // still our daemon (see lib/daemon-pid); a stale/reused pid is never blindly killed.
  stopRecordedDaemon(ZENUX_DIR)
}

// #97: a normal uninstall leaves ~/.zenux/vault.key + vault.db side-by-side, so the
// encrypted vault stays fully recoverable after "uninstall". --wipe-vault removes the
// key material (key, db, CA private key + dir). It's a SEPARATE, explicit flag — never
// folded into --purge — because wiping the vault before running znxr-restore permanently
// destroys the real secrets hidden behind every ZNXR_ token still in the user's files.
function wipeVault(): void {
  const key = path.join(ZENUX_DIR, 'vault.key')
  // Best-effort overwrite of the 32-byte key before unlink so a raw disk scrape can't
  // trivially recover it. Node has no true secure-erase (SSD wear-levelling/journaling
  // may retain copies); this is defense-in-depth, not a guarantee.
  try {
    if (fs.existsSync(key)) {
      const n = fs.statSync(key).size
      fs.writeFileSync(key, require('crypto').randomBytes(Math.max(n, 64)))
    }
  } catch { /* ignore */ }
  for (const p of ['vault.key', 'vault.db']) {
    try { fs.rmSync(path.join(ZENUX_DIR, p), { force: true }) } catch { /* ignore */ }
  }
  try { fs.rmSync(path.join(ZENUX_DIR, 'ca'), { recursive: true, force: true }) } catch { /* ignore */ }
  console.log(`[zenux] vault key + db + CA removed from ${ZENUX_DIR} (irreversible)`)
}

function main(): void {
  const purge = process.argv.includes('--purge')
  const wipe = process.argv.includes('--wipe-vault')
  let recovery: { restore: string; uninstall: string } | null = null

  // `--purge` removes BIN, so any post-uninstall instruction pointing into BIN is false.
  // Preserve only the two self-contained recovery tools before teardown. If that cannot be
  // done, refuse the purge and leave the installed bundle intact.
  if (purge && !wipe) {
    try { recovery = preserveRecoveryTools() }
    catch (e) {
      console.error(`[zenux] refusing --purge: ${(e as Error).message}`)
      process.exitCode = 1
      return
    }
  }

  stopDaemon()
  console.log('[zenux] daemon stopped and autostart removed')

  const legacyCleared = unwireHooksAt(LEGACY_SETTINGS)
  if (legacyCleared) console.log(`[zenux] Zenux hooks also removed from the pre-fix location -> ${LEGACY_SETTINGS}`)
  console.log(unwireHooksAt(SETTINGS)
    ? `[zenux] Zenux hooks removed (your other hooks preserved) -> ${SETTINGS}`
    : `[zenux] no Zenux hooks found to remove`)
  console.log(unwireHooksAt(CODEX_HOOKS)
    ? `[zenux] Zenux Codex hooks removed (your other hooks preserved) -> ${CODEX_HOOKS}`
    : `[zenux] no Zenux Codex hooks found to remove`)

  try { fs.rmSync(path.join(HOME, '.local', 'bin', 'zenux'), { force: true }) } catch { /* ignore */ }
  if (process.platform === 'win32') removeWindowsCli()

  const ca = uninstallCA()
  console.log(`[zenux] ${ca.message}`)
  if (ca.command) console.log(`\n  ${ca.command}\n`)

  if (purge) {
    try { fs.rmSync(BIN, { recursive: true, force: true }); console.log(`[zenux] removed installed bundle -> ${BIN}`) }
    catch (e) { console.error(`[zenux] could not remove ${BIN}: ${(e as Error).message}`) }
  }

  if (wipe) {
    console.log('[zenux] --wipe-vault: any ZNXR_ token still in your files becomes UNRESOLVABLE after this.')
    console.log('         This is irreversible. Restore tokenized files BEFORE running --wipe-vault.')
    wipeVault()
  }

  console.log('[zenux] uninstalled. Restart Claude Code/Codex so loaded hooks unload.')
  if (!wipe) {
    const restoreTool = recovery?.restore || path.join(BIN, 'znxr-restore.js')
    const uninstallTool = recovery?.uninstall || path.join(BIN, 'znxr-uninstall.js')
    console.log('[zenux] config files may still contain ZNXR_ tokens — put the real secrets back FIRST with:')
    console.log(`         node ${restoreTool} <file>   (do this before wiping the vault)`)
    console.log(`[zenux] then remove the key material: node ${uninstallTool} --wipe-vault`)
    console.log(`[zenux]   (leaving it means the encrypted vault + its key stay recoverable on disk)`)
  }
}

main()
