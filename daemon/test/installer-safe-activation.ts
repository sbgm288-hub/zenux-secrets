// Real shell-level regression for the installer activation boundary. It proves a custom
// ZENUX_DIR cannot make Zenux take over an unrelated bin directory, verifies the archive's
// internal manifest before activation, and exercises a clean install plus atomic upgrade.

import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import * as crypto from 'crypto'
import { spawnSync } from 'child_process'

const root = path.resolve(__dirname, '..', '..')
const installer = path.join(root, 'apps', 'installer', 'install.sh')
const cliInstaller = path.join(root, 'apps', 'installer', 'zenux-cli.sh')
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-installer-safe-'))
const upstream = path.join(work, 'upstream')
fs.mkdirSync(upstream)

const sha = (b: Buffer | string) => crypto.createHash('sha256').update(b).digest('hex')

function makeBundle(name: string, corruptInternal = false): string {
  const src = path.join(work, `${name}-src`)
  fs.mkdirSync(src)
  const connector = `require('fs').writeFileSync(require('path').join(process.env.ZENUX_DIR, 'connected'), 'yes')\n`
  fs.writeFileSync(path.join(src, 'VERSION'), 'test\n')
  fs.writeFileSync(path.join(src, 'znxr-connect.js'), connector)
  const versionHash = corruptInternal ? '0'.repeat(64) : sha('test\n')
  fs.writeFileSync(path.join(src, 'SHA256SUMS'), [
    `${versionHash}  ./VERSION`,
    `${sha(connector)}  ./znxr-connect.js`,
  ].join('\n') + '\n')
  const archive = path.join(upstream, `${name}.tgz`)
  const tar = spawnSync('tar', ['-czf', archive, '-C', src, '.'], { encoding: 'utf8' })
  if (tar.status !== 0) throw new Error(`tar failed: ${tar.stderr}`)
  const bytes = fs.readFileSync(archive)
  fs.writeFileSync(archive + '.sha256', `${sha(bytes)}  ${path.basename(archive)}\n`)
  return archive
}

function run(target: string, archive: string) {
  const env = { ...process.env, HOME: path.join(work, 'home'), ZENUX_DIR: target, ZENUX_TARBALL_URL: `file://${archive}` }
  delete (env as any).CLAUDECODE
  return spawnSync('bash', [installer], { encoding: 'utf8', env })
}

const checks: [string, boolean][] = []
const good = makeBundle('good')

// The exact pre-fix hazard: target/bin already belongs to something else.
const foreign = path.join(work, 'foreign-zenux-parent')
fs.mkdirSync(path.join(foreign, 'bin'), { recursive: true })
const keep = path.join(foreign, 'bin', 'keep-me')
fs.writeFileSync(keep, 'important')
const refused = run(foreign, good)
checks.push(
  ['unrelated bin directory is refused', refused.status !== 0 && /non-Zenux directory/.test(refused.stderr)],
  ['unrelated file is byte-preserved', fs.readFileSync(keep, 'utf8') === 'important'],
)

const fresh = path.join(work, 'client-zenux')
const installed = run(fresh, good)
checks.push(
  ['fresh dedicated Zenux directory installs', installed.status === 0],
  ['connector ran from activated bundle', fs.readFileSync(path.join(fresh, 'connected'), 'utf8') === 'yes'],
  ['activated connector exists', fs.existsSync(path.join(fresh, 'bin', 'znxr-connect.js'))],
  ['install root is owner-only', (fs.statSync(fresh).mode & 0o777) === 0o700],
)

// Upgrade the same valid installation and prove no broad/glob deletion or stale backups.
fs.writeFileSync(path.join(fresh, 'bin', 'old-only'), 'old')
const upgraded = run(fresh, good)
checks.push(
  ['existing identified Zenux install upgrades', upgraded.status === 0],
  ['old bundle was replaced as one directory', !fs.existsSync(path.join(fresh, 'bin', 'old-only'))],
  ['successful upgrade removes its explicit backup', !fs.readdirSync(fresh).some(f => f.startsWith('.bin.backup.'))],
)

const bad = makeBundle('bad-internal', true)
const badTarget = path.join(work, 'bad-zenux')
const badRun = run(badTarget, bad)
checks.push(
  ['internal manifest mismatch fails closed', badRun.status !== 0 && /internal bundle manifest mismatch/.test(badRun.stderr)],
  ['unverified bundle is never activated', !fs.existsSync(path.join(badTarget, 'bin'))],
  ['install.sh and zenux-cli.sh remain byte-identical', fs.readFileSync(installer).equals(fs.readFileSync(cliInstaller))],
)

// #461 — the retired start/stop pair must never be back in the published origin.
//
// They predate the bundle installer and wired PreToolUse to
// `ts-node "$HOME\.zenux\src\daemon\znxr-hook.ts"` — a path no 0.3.0 install has — with a
// narrower matcher than the shipped `*`, then printed "Zenux is ON - all Claude sessions are
// protected." A published script that breaks the gate and reports success is the worst thing
// this directory can serve, so the check is doubled: the files must be gone, AND named in
// .vercelignore, so restoring one by hand still cannot deploy it.
const installerDir = path.join(root, 'apps', 'installer')
const vercelIgnore = fs.readFileSync(path.join(installerDir, '.vercelignore'), 'utf8')
  .split('\n').map(l => l.trim()).filter(l => l && !l.startsWith('#'))
for (const retired of ['start.ps1', 'stop.ps1']) {
  checks.push(
    [`${retired} is not in apps/installer`, !fs.existsSync(path.join(installerDir, retired))],
    [`${retired} is excluded from the published origin`, vercelIgnore.includes(retired)],
  )
}

let pass = 0
for (const [label, ok] of checks) { console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`); if (ok) pass++ }
console.log(`\n${pass}/${checks.length} passed`)
if (pass !== checks.length) console.log(`--- install stderr ---\n${installed.stderr}\n--- bad stderr ---\n${badRun.stderr}`)
fs.rmSync(work, { recursive: true, force: true })
process.exit(pass === checks.length ? 0 : 1)
