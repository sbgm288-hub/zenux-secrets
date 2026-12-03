// Installed daemon version (#168): so a running install can be identified against
// source, instead of silently lagging fixes with no way to tell. Production installs
// are esbuild-bundled per entrypoint (see build-tarball.sh) with no package.json
// shipped alongside, so a VERSION file is written into the bundle at build time.
// Dev (ts-node running straight from daemon/ source) has no VERSION file, so it falls
// back to package.json's version field. Callers pass their OWN __dirname — do not
// default to this module's __dirname, since esbuild bundling collapses every
// entrypoint's __dirname to the bundle's own location, not this file's original path.
import * as fs from 'fs'
import * as path from 'path'

export function getInstalledVersion(dir: string): string {
  try { return fs.readFileSync(path.join(dir, 'VERSION'), 'utf8').trim() } catch { /* not a prod bundle */ }
  try { return JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')).version } catch { /* not dev source dir */ }
  return 'unknown'
}
