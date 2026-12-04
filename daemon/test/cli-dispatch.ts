// #263 — the Windows `zenux` command. zenux.cmd forwards to znxr-wincli.js, which must map each
// subcommand to the same Node entrypoint the bash CLI (apps/installer/zenux) uses, pass every
// argument through unchanged, and return the entrypoint's exit code. Run against stand-in
// entrypoints in a scratch bundle dir (ZENUX_CLI_BIN), so nothing real is executed.

import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { Checker } from './_util'

const DAEMON = path.join(__dirname, '..')
const REPO = path.join(DAEMON, '..')
const TSNODE = path.join(DAEMON, 'node_modules', '.bin', 'ts-node')
const CLI = path.join(DAEMON, 'znxr-wincli.ts')

export function run(): Checker {
  const c = new Checker()
  const { ENTRYPOINTS } = require('../znxr-wincli') as typeof import('../znxr-wincli')
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-wincli-'))
  fs.writeFileSync(path.join(bin, 'VERSION'), '9.9.9\n')
  for (const file of Object.values(ENTRYPOINTS)) {
    // Each stand-in prints which file ran and the argv it received, and exits 3 so the test
    // can see the exit code travel back through the dispatcher.
    fs.writeFileSync(path.join(bin, file),
      `process.stdout.write(JSON.stringify({ file: ${JSON.stringify(file)}, argv: process.argv.slice(2) })); process.exit(3)\n`)
  }
  const cli = (args: string[], env: Record<string, string> = {}) =>
    spawnSync(TSNODE, ['--transpile-only', CLI, ...args], {
      encoding: 'utf8', env: { ...process.env, ZENUX_CLI_BIN: bin, ...env },
    })

  // The bash CLI is the reference: every subcommand it routes to a node entrypoint must be
  // routed to the same one here.
  const bash = fs.readFileSync(path.join(REPO, 'apps', 'installer', 'zenux'), 'utf8')
  for (const [cmd, file] of Object.entries(ENTRYPOINTS)) {
    c.ok(new RegExp(`\\b${cmd}\\)\\s*\\n(?:\\s*#.*\\n)*\\s*exec node "\\$BIN/${file.replace('.', '\\.')}"`).test(bash),
      `${cmd} -> ${file}, same as the bash CLI`)
    const r = cli([cmd, '--flag', 'two words', ''])
    let out: any = null
    try { out = JSON.parse(r.stdout) } catch { /* reported below */ }
    c.ok(out?.file === file, `zenux ${cmd} runs ${file}`)
    c.ok(JSON.stringify(out?.argv) === JSON.stringify(['--flag', 'two words', '']),
      `zenux ${cmd} passes every argument through unchanged (spaces, empty string)`)
    c.ok(r.status === 3, `zenux ${cmd} returns the entrypoint's exit code`)
  }

  const v = cli(['version'])
  c.ok(v.status === 0 && /zenux \(bundled\) 9\.9\.9/.test(v.stdout), 'zenux version reads VERSION from the bundle')
  c.ok(!/contacting/.test(v.stdout), 'zenux version makes no network call without --check')
  c.ok(/9\.9\.9/.test(cli(['--version']).stdout), '--version is an alias')

  const d = cli(['dashboard'], { ZNXR_PORT: '15555' })
  c.ok(d.status === 0 && /127\.0\.0\.1:15555/.test(d.stdout), 'zenux dashboard prints the local address')

  const h = cli(['no-such-command'])
  c.ok(h.status === 0 && /zenux verify/.test(h.stdout), 'an unknown subcommand prints help, like the bash CLI')

  fs.rmSync(path.join(bin, 'znxr-verify.js'))
  const missing = cli(['verify'])
  c.ok(missing.status === 1 && /install\.ps1/.test(missing.stderr), 'a missing entrypoint fails with a reinstall hint')

  // zenux.cmd: line 1 runs the dispatcher with every argument; later lines are parsed only after
  // it returns, so %ERRORLEVEL% is node's exit code (a one-line `& exit /b` lost it in CI), and it
  // removes its own folder when uninstall left the marker (deleting a running batch file from
  // outside ends in "The batch file cannot be found"). `(goto) 2>nul` ends the batch context
  // first, so cmd never reads the deleted file again and rmdir's status is the exit code.
  const shim = fs.readFileSync(path.join(REPO, 'apps', 'installer', 'zenux.cmd'), 'utf8')
  const lines = shim.split(/\r?\n/).filter(l => l.trim() !== '')
  // Line 3 exits with node's code. Line 2 removes the folder only when it is named "cli"
  // (a copy of zenux.cmd anywhere else must never delete its own folder, marker or not).
  c.ok(lines.length === 3, 'zenux.cmd has exactly three lines')
  c.ok(/ZENUX_VIA_SHIM=1" & set "ZENUX_SHIM_DIR=%~dp0" & node "%~dp0\.\.\\bin\\znxr-wincli\.js" %\*$/.test(lines[0] || ''),
    'zenux.cmd forwards every argument to ..\\bin\\znxr-wincli.js and marks itself as the caller')
  c.ok(/uninstalled" if \/i "%ZENUX_SHIM_DIR:~-5%"=="\\cli\\" \(.*\(goto\) 2>nul & rmdir \/s \/q "%~dp0\."\)$/.test(lines[1] || ''),
    'zenux.cmd removes its own folder after uninstall, and only a folder named cli')
  c.ok(/^@exit \/b %ERRORLEVEL%$/.test(lines[2] || ''), "zenux.cmd returns the dispatcher's exit code")

  // The shipped bundle carries all three pieces. Skipped while build-tarball.sh is replacing
  // the tarball; CI's daemon-suite checks the committed one.
  if (process.env.ZENUX_REBUILDING_TARBALL !== '1') {
    const tgz = path.join(REPO, 'apps', 'installer', 'zenux-daemon.tgz')
    const listed = spawnSync('tar', ['-tzf', tgz], { encoding: 'utf8' }).stdout
    for (const f of ['znxr-wincli.js', 'zenux.cmd', 'zenux-path.ps1']) {
      c.ok(new RegExp(`(^|/)${f.replace('.', '\\.')}$`, 'm').test(listed), `the bundle ships ${f}`)
    }
  }
  fs.rmSync(bin, { recursive: true, force: true })
  return c
}
