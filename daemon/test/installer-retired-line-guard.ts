// #414 — 0.3.0 must never install over the retired 0.4.x broker line.
//
// 0.4.x installs a ROOT-OWNED broker under /usr/lib/zenux plus a system service, and only its
// own uninstaller removes them. 0.3.0 ships neither, and activates by replacing $BIN wholesale
// — so installing over 0.4.x strips away the only remover and leaves the privileged half
// running. This proves the installer refuses that, refuses it BEFORE touching anything, and
// still installs normally on a virgin machine and over an existing 0.3.0.
//
// Hermetic: a fake bundle over file://, a throwaway ZENUX_DIR, no network, no daemon, no sudo.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import * as crypto from 'crypto'
import { spawnSync } from 'child_process'

const root = path.resolve(__dirname, '..', '..')
const installer = path.join(root, 'apps', 'installer', 'install.sh')
const cliInstaller = path.join(root, 'apps', 'installer', 'zenux-cli.sh')
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-retired-guard-'))
const upstream = path.join(work, 'upstream')
fs.mkdirSync(upstream)

const sha = (b: Buffer | string) => crypto.createHash('sha256').update(b).digest('hex')
const checks: Array<[string, boolean]> = []

const BEGIN = '# --- BEGIN RETIRED-LINE GUARD (#414) ---'
const END = '# --- END RETIRED-LINE GUARD (#414) ---'

function extractGuard(src: string): string {
  const lines = src.split('\n')
  const start = lines.findIndex(l => l.trim() === BEGIN)
  const stop = lines.findIndex(l => l.trim() === END)
  if (start === -1 || stop === -1 || stop <= start) throw new Error('retired-line guard markers not found')
  return lines.slice(start, stop + 1).join('\n')
}

// ---------------------------------------------------------------- the shipped bytes
const installSrc = fs.readFileSync(installer, 'utf8')
const cliSrc = fs.readFileSync(cliInstaller, 'utf8')
const guard = extractGuard(installSrc)
checks.push(
  ['guard block present in install.sh', guard.length > 0],
  ['install.sh and zenux-cli.sh carry a byte-identical guard block', extractGuard(cliSrc) === guard],
  ['install.sh and zenux-cli.sh are byte-identical overall', fs.readFileSync(installer).equals(fs.readFileSync(cliInstaller))],
)

// The guard must run before the first thing that touches the machine. Compare line offsets in
// the shipped file rather than trusting the author to have put it in the right place.
/** The guard with comment lines stripped — what actually executes. */
const guardCode = guard.replace(/^\s*#.*$/gm, '')

const lines = installSrc.split('\n')
const guardEndLine = lines.findIndex(l => l.trim() === END)
const firstMutation = lines.findIndex(l => /^\s*(mkdir -p "\$BASE"|chmod 700 "\$BASE"|tmp="\$\(mktemp -d\)")/.test(l))
checks.push(
  ['guard is positioned before the first mkdir/chmod/mktemp', guardEndLine > 0 && firstMutation > guardEndLine],
  ['guard never invokes sudo', !/\bsudo\b/.test(guardCode)],
  ['guard never writes, removes or downloads', !/\b(mkdir|rm|mv|cp|curl|tar|touch|chmod)\b/.test(guardCode)],
)

// Exact-path matching only: the literal system paths must be present, and no substring test.
for (const p of [
  '/usr/lib/zenux/zenux-broker',
  '/etc/systemd/system/zenux-broker.service',
  '/usr/lib/systemd/system/zenux-broker.service',
  '/lib/systemd/system/zenux-broker.service',
]) checks.push([`guard probes exact path ${p}`, guard.includes(p)])

// ---------------------------------------------------------------- fixtures
function makeBundle(name: string): string {
  const src = path.join(work, `${name}-src`)
  fs.mkdirSync(src)
  const connector = `require('fs').writeFileSync(require('path').join(process.env.ZENUX_DIR, 'connected'), 'yes')\n`
  fs.writeFileSync(path.join(src, 'VERSION'), '0.3.0\n')
  fs.writeFileSync(path.join(src, 'znxr-connect.js'), connector)
  fs.writeFileSync(path.join(src, 'SHA256SUMS'), [
    `${sha('0.3.0\n')}  ./VERSION`,
    `${sha(connector)}  ./znxr-connect.js`,
  ].join('\n') + '\n')
  const archive = path.join(upstream, `${name}.tgz`)
  const tar = spawnSync('tar', ['-czf', archive, '-C', src, '.'], { encoding: 'utf8' })
  if (tar.status !== 0) throw new Error(`tar failed: ${tar.stderr}`)
  fs.writeFileSync(archive + '.sha256', `${sha(fs.readFileSync(archive))}  ${path.basename(archive)}\n`)
  return archive
}

const bundle = makeBundle('bundle')

function run(target: string, script = installer, tarball: string = bundle, extraEnv: Record<string, string> = {}) {
  return spawnSync('bash', [script], {
    encoding: 'utf8',
    env: { ...process.env, ZENUX_DIR: target, ZENUX_TARBALL_URL: `file://${tarball}`, CLAUDECODE: '' },
  })
}

/** Recursive content fingerprint: relative path + mode + bytes for every file under dir. */
function fingerprint(dir: string): string {
  const out: string[] = []
  const walk = (d: string) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(d, e.name)
      const rel = path.relative(dir, full)
      if (e.isDirectory()) { out.push(`d ${rel}`); walk(full) }
      else if (e.isSymbolicLink()) out.push(`l ${rel} -> ${fs.readlinkSync(full)}`)
      else out.push(`f ${rel} ${(fs.statSync(full).mode & 0o777).toString(8)} ${sha(fs.readFileSync(full))}`)
    }
  }
  walk(dir)
  return out.join('\n')
}

/** A 0.4.x install as it really looks: bin dir, connector, and whichever marker we are testing. */
function makeExisting(name: string, version: string, extraFiles: string[] = []): string {
  const target = path.join(work, name)
  const bin = path.join(target, 'bin')
  fs.mkdirSync(bin, { recursive: true })
  fs.writeFileSync(path.join(bin, 'znxr-connect.js'), '// pre-existing install\n')
  fs.writeFileSync(path.join(bin, 'VERSION'), `${version}\n`)
  fs.writeFileSync(path.join(bin, 'zenux'), '#!/usr/bin/env bash\n# pre-existing CLI\n')
  for (const f of extraFiles) fs.writeFileSync(path.join(bin, f), 'pre-existing 0.4.x artifact\n')
  return target
}

const REFUSAL = /Existing Zenux 0\.4\.x installation detected/

// ---------------------------------------------------------------- A. virgin machine
{
  const target = path.join(work, 'virgin-zenux')
  const r = run(target)
  checks.push(
    ['A. virgin machine: installer succeeds', r.status === 0],
    ['A. virgin machine: 0.3.0 activated', fs.existsSync(path.join(target, 'bin', 'VERSION'))
      && fs.readFileSync(path.join(target, 'bin', 'VERSION'), 'utf8').trim() === '0.3.0'],
    ['A. virgin machine: connector ran', fs.existsSync(path.join(target, 'connected'))],
    ['A. virgin machine: guard stayed silent', !REFUSAL.test(r.stderr)],
  )
}

// ---------------------------------------------------------------- B. existing healthy 0.3.0
{
  const target = makeExisting('existing-030', '0.3.0')
  const r = run(target)
  checks.push(
    ['B. existing 0.3.0: reinstall succeeds', r.status === 0],
    ['B. existing 0.3.0: bundle replaced in place', fs.readFileSync(path.join(target, 'bin', 'VERSION'), 'utf8').trim() === '0.3.0'
      && fs.readFileSync(path.join(target, 'bin', 'znxr-connect.js'), 'utf8').includes('writeFileSync')],
    ['B. existing 0.3.0: not mistaken for the retired line', !REFUSAL.test(r.stderr)],
  )
}

// ---------------------------------------------------------------- C. installed 0.4.1
for (const v of ['0.4.0', '0.4.1', '0.4.12']) {
  const target = makeExisting(`existing-${v}`, v)
  const before = fingerprint(target)
  const r = run(target)
  checks.push(
    [`C. installed ${v}: refused (exit ${r.status})`, r.status === 1],
    [`C. installed ${v}: names the retired line`, REFUSAL.test(r.stderr)],
    [`C. installed ${v}: reports the detected version`, r.stderr.includes(`installed version ${v}`)],
    [`C. installed ${v}: machine unchanged`, fingerprint(target) === before],
  )
}

// ---------------------------------------------------------------- D. broker binary in $BIN
for (const marker of ['zenux-broker-linux-amd64', 'zenux-broker-linux-arm64', 'zenux-system-install', 'zenux-system-uninstall']) {
  const target = makeExisting(`broker-${marker}`, '0.3.0', [marker])
  const before = fingerprint(target)
  const r = run(target)
  checks.push(
    [`D. ${marker} present: refused`, r.status === 1 && REFUSAL.test(r.stderr)],
    [`D. ${marker} present: named in the message`, r.stderr.includes(marker)],
    [`D. ${marker} present: machine unchanged`, fingerprint(target) === before],
  )
}

// ---------------------------------------------------------------- E. broker service (system paths)
// The shipped guard hardcodes absolute system paths that cannot be created without root, so
// this runs the SAME guard logic with only those literals repointed at a sandbox — the exact
// technique used for the origin constant elsewhere. The literals themselves are asserted above.
{
  const sysroot = path.join(work, 'sysroot')
  const repointed = path.join(work, 'install-repointed.sh')
  // One pass, longest alternative first: a two-step replace would let /lib/systemd/system/
  // re-rewrite the /usr/lib/systemd/system/ path this same loop had just produced.
  fs.writeFileSync(repointed, installSrc.replace(
    /\/usr\/lib\/systemd\/system\/|\/usr\/lib\/zenux\/|\/etc\/systemd\/system\/|\/lib\/systemd\/system\//g,
    m => `${sysroot}${m}`))

  for (const rel of [
    'usr/lib/zenux/zenux-broker',
    'usr/lib/zenux/zenux-system-uninstall',
    'etc/systemd/system/zenux-broker.service',
    'usr/lib/systemd/system/zenux-broker.service',
    'lib/systemd/system/zenux-broker.service',
  ]) {
    fs.rmSync(sysroot, { recursive: true, force: true })
    fs.mkdirSync(path.dirname(path.join(sysroot, rel)), { recursive: true })
    fs.writeFileSync(path.join(sysroot, rel), 'root-owned 0.4.x component\n')
    const target = path.join(work, `sys-zenux-${rel.replace(/\//g, '_')}`)
    const r = run(target, repointed)
    checks.push(
      [`E. ${rel} present: refused`, r.status === 1 && REFUSAL.test(r.stderr)],
      [`E. ${rel} present: nothing was created`, !fs.existsSync(target)],
    )
  }
  fs.rmSync(sysroot, { recursive: true, force: true })
  // and with the system tree absent, the same repointed script installs normally
  const clean = path.join(work, 'sys-clean-zenux')
  const r = run(clean, repointed)
  checks.push(['E. system tree absent: installs normally', r.status === 0 && fs.existsSync(path.join(clean, 'connected'))])
}

// ---------------------------------------------------------------- F. refusal precedes activation
{
  // Point the tarball at a path that does not exist. If the guard ran first, the failure is the
  // refusal; if the installer downloaded first, it would be a download error instead.
  const target = makeExisting('order', '0.4.1')
  const r = run(target, installer, path.join(work, 'does-not-exist.tgz'))
  checks.push(
    ['F. refusal wins over the download step', r.status === 1 && REFUSAL.test(r.stderr)],
    ['F. no download was attempted', !/download failed/.test(r.stderr)],
    ['F. no staging directory was created', fs.readdirSync(target).every(e => !e.startsWith('.bin.install.') && !e.startsWith('.bin.backup.'))],
    ['F. connector never ran', !fs.existsSync(path.join(target, 'connected'))],
  )
}

// ---------------------------------------------------------------- G. nothing altered on refusal
{
  const target = makeExisting('untouched', '0.4.1', ['zenux-broker-linux-amd64'])
  fs.writeFileSync(path.join(target, 'bin', 'payload.txt'), 'user data that must survive\n')
  const before = fingerprint(target)
  const beforeMtime = fs.statSync(path.join(target, 'bin', 'payload.txt')).mtimeMs
  const r = run(target)
  checks.push(
    ['G. refusal exits non-zero', r.status === 1],
    ['G. every file byte-identical after refusal', fingerprint(target) === before],
    ['G. mtimes untouched', fs.statSync(path.join(target, 'bin', 'payload.txt')).mtimeMs === beforeMtime],
    ['G. message states nothing was changed', /Nothing on this machine was changed/.test(r.stderr)],
    ['G. message prints the verified 0.4.x uninstall command', /zenux uninstall/.test(r.stderr)],
  )
}

// ---------------------------------------------------------------- no false positives
{
  const target = makeExisting('false-positive', '0.3.0', [
    'broker', 'my-broker-notes.txt', 'zenux-broker', 'broker-README.md',
    'zenux-system-install.bak', 'notes-about-zenux-broker.service.txt',
  ])
  const r = run(target)
  checks.push(
    ['no false positive: unrelated names containing "broker" do not block', r.status === 0 && !REFUSAL.test(r.stderr)],
    ['no false positive: 0.3.0 still activated', fs.existsSync(path.join(target, 'connected'))],
  )
}
{
  // A version that merely starts with "0.4" as a substring of a longer field must not match,
  // and neighbouring lines must not either.
  for (const v of ['0.3.0', '0.14.0', '1.0.4', '0.40.0']) {
    const target = makeExisting(`ver-${v}`, v)
    const r = run(target)
    checks.push([`no false positive: version ${v} installs normally`, r.status === 0 && !REFUSAL.test(r.stderr)])
  }
}

// ---------------------------------------------------------------- H. shipped artifact is clean
// build-tarball.sh sets ZENUX_REBUILDING_TARBALL=1 while it replaces the committed tarball, so
// checks of the OLD bytes are skipped there; CI's daemon-suite runs them on the committed result.
if (process.env.ZENUX_REBUILDING_TARBALL === '1') {
  console.log('SKIP  H. committed tarball contents: build-tarball.sh is rebuilding it')
} else {
  const tgz = path.join(root, 'apps', 'installer', 'zenux-daemon.tgz')
  const listed = spawnSync('tar', ['-tzf', tgz], { encoding: 'utf8' }).stdout
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-artifact-'))
  spawnSync('tar', ['-xzf', tgz, '-C', dir])
  const hits = spawnSync('grep', ['-rIlE', 'zenux-broker|cosign|system-install|/usr/lib/zenux', dir], { encoding: 'utf8' }).stdout.trim()
  checks.push(
    ['H. shipped bundle lists no broker component', !/zenux-broker|zenux-system-(install|uninstall)/.test(listed)],
    ['H. shipped bundle contains no broker/cosign/system-install code', hits === ''],
    // The guard is about the LINE (0.3.x, never the retired 0.4.x broker line), not one patch.
    ['H. shipped bundle reports a 0.3.x version', /^0\.3\.\d+$/.test(fs.readFileSync(path.join(dir, 'VERSION'), 'utf8').trim())],
  )
  fs.rmSync(dir, { recursive: true, force: true })
}

let pass = 0
for (const [label, ok] of checks) { console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`); if (ok) pass++ }
console.log(`\n${pass}/${checks.length} passed`)
fs.rmSync(work, { recursive: true, force: true })
process.exit(pass === checks.length ? 0 : 1)
