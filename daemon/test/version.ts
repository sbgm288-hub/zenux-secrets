// #168: prove getInstalledVersion() actually identifies what's installed, so a machine's
// version isn't a silent unknown. Exercises the real function against synthetic bundle
// directories — never the real ~/.zenux/bin.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker } from './_util'
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { getInstalledVersion } = require('../lib/version')

function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-version-'))
}

export function run(): Checker {
  const c = new Checker()

  // Production shape: build-tarball.sh writes a VERSION file into the bundle (no
  // package.json shipped alongside it).
  const prod = tmpDir()
  fs.writeFileSync(path.join(prod, 'VERSION'), '0.4.2\n')
  c.ok(getInstalledVersion(prod) === '0.4.2', 'reads the version from a prod-shaped bundle (VERSION file, trimmed)')

  // Dev shape: ts-node running straight from daemon/ source — no VERSION file, real package.json.
  const dev = tmpDir()
  fs.writeFileSync(path.join(dev, 'package.json'), JSON.stringify({ version: '0.1.0' }))
  c.ok(getInstalledVersion(dev) === '0.1.0', 'falls back to package.json version in a dev-shaped source dir')

  // VERSION wins when both are present (matches the real bundle layout: build-tarball.sh
  // never ships package.json, so this only guards the precedence itself).
  const both = tmpDir()
  fs.writeFileSync(path.join(both, 'VERSION'), '9.9.9')
  fs.writeFileSync(path.join(both, 'package.json'), JSON.stringify({ version: '0.1.0' }))
  c.ok(getInstalledVersion(both) === '9.9.9', 'VERSION file takes precedence over package.json when both exist')

  // Neither present -> an honest 'unknown', never a throw.
  const empty = tmpDir()
  c.ok(getInstalledVersion(empty) === 'unknown', 'reports "unknown" (not a throw) when neither VERSION nor package.json exist')

  for (const d of [prod, dev, both, empty]) fs.rmSync(d, { recursive: true, force: true })
  return c
}

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.fail === 0 ? 'PASS' : 'FAIL'} version: ${c.pass} passed, ${c.fail} failed`)
  process.exit(c.fail === 0 ? 0 : 1)
}
