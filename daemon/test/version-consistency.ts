// #411 — the website, the installer, the CLI and the shipped artifact must describe ONE product.
//
// The failure this exists to prevent is not cosmetic. `zenux-secrets.vercel.app/VERSION` is what
// `zenux version --check` fetches to tell a customer whether a newer build exists, and
// the marketing page advertised its own copy of the version. Neither had a
// mechanical link to `daemon/package.json` — the field that is actually baked into the bundle
// and reported by the running product. They agreed only because a human kept them agreeing.
//
// The measured consequence of them NOT agreeing, live at the time this was written: the site
// advertised 0.3.0 while `zenux-secrets.vercel.app` served a 0.4.1 installer, so a customer who
// read "Zenux 0.3.0" and ran the install command on that same page received a different
// generation of the product — one whose `zenux status` reports NOT PROTECTED without a
// privileged broker the 0.3.0 page never mentions.
//
// So: one authority (daemon/package.json), everything else generated, and this checks that the
// generated files are current AND that the committed tarball — the bytes a customer actually
// installs — carries the same number.
import { execFileSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker } from './_util'

const ROOT = path.resolve(__dirname, '..', '..')

export function run(): Checker {
  const c = new Checker()

  const authority = JSON.parse(fs.readFileSync(path.join(ROOT, 'daemon', 'package.json'), 'utf8')).version as string
  c.ok(/^\d+\.\d+\.\d+$/.test(authority), `the authority (daemon/package.json) is a plain semver triple: ${authority}`)

  // Freshness, the same way the legal pages and the plugin bundles are checked: run the real
  // generator in --check mode rather than re-deriving the expected contents here, so this test
  // cannot pass against a generator that has stopped working.
  let syncOk = true
  let syncOut = ''
  try {
    syncOut = execFileSync(process.execPath, [path.join(ROOT, 'scripts', 'sync-version.mjs'), '--check'], {
      encoding: 'utf8', cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'],
    })
  } catch (e) {
    syncOk = false
    syncOut = String((e as { stderr?: string; message?: string }).stderr || (e as Error).message)
  }
  c.ok(syncOk, syncOk
    ? `every derived version file is current (${syncOut.trim()})`
    : `STALE — run \`node scripts/sync-version.mjs\` and commit: ${syncOut.trim().replace(/\n/g, ' | ')}`)

  // The publicly served /VERSION. `zenux version --check` compares this against the installed
  // bundle's own VERSION, so a mismatch is not a typo — it is the update check lying.
  const published = fs.readFileSync(path.join(ROOT, 'apps', 'installer', 'VERSION'), 'utf8').trim()
  c.ok(published === authority, `apps/installer/VERSION (served at /VERSION) is ${published}, authority is ${authority}`)

  // THE ONE THAT MATTERS: the bytes a customer installs. Everything above is a source file; this
  // is the committed artifact the install script downloads, extracts and runs.
  const tgz = path.join(ROOT, 'apps', 'installer', 'zenux-daemon.tgz')
  // build-tarball.sh sets ZENUX_REBUILDING_TARBALL=1 while it replaces the committed tarball, so
  // checks of the OLD bytes are skipped there; CI's daemon-suite runs them on the committed result.
  if (process.env.ZENUX_REBUILDING_TARBALL === '1') {
    console.log('SKIP  committed tarball contents: build-tarball.sh is rebuilding it')
    return c
  }
  if (!fs.existsSync(tgz)) {
    c.ok(false, 'apps/installer/zenux-daemon.tgz is missing — there is no artifact to install')
    return c
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-ver-'))
  try {
    execFileSync('tar', ['xzf', tgz, '-C', dir], { stdio: 'ignore' })
    const shipped = fs.readFileSync(path.join(dir, 'VERSION'), 'utf8').trim()
    c.ok(shipped === authority,
      `the tarball a customer installs reports ${shipped}, authority is ${authority}`)

    // The CLI dispatcher inside the bundle is what prints `zenux version`. If the bundle ships
    // without it the customer has no way to check what they are running.
    c.ok(fs.existsSync(path.join(dir, 'zenux')), 'the bundle ships the `zenux` CLI dispatcher')
    c.ok(fs.existsSync(path.join(dir, 'znxr-status.js')), 'the bundle ships znxr-status.js, so `zenux status` works on a fresh install')

    // No 0.4.x privileged-broker component may ride along in the customer artifact.
    const names = fs.readdirSync(dir)
    const broker = names.filter(n => /broker|system-install|cosign/i.test(n))
    c.ok(broker.length === 0, broker.length === 0
      ? 'the customer artifact carries no broker / system-install / cosign component'
      : `the customer artifact carries 0.4.x components: ${broker.join(', ')}`)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }

  return c
}

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.pass}/${c.pass + c.fail} passed`)
  process.exit(c.fail === 0 ? 0 : 1)
}
