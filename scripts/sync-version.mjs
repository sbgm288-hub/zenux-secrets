#!/usr/bin/env node
// One authoritative customer-facing version, derived everywhere else.  (#411)
//
// THE AUTHORITY IS `daemon/package.json`'s `version` field.
//
// It is the authority because it is the only one the shipped product cannot lie about:
// `build-tarball.sh` writes it into the bundle as a plain `VERSION` file, `lib/version.ts`
// reads that file, and it is what `zenux version`, `/api/status.version` and the dashboard
// report. Every other declaration is a copy that a human types, and copies drift.
//
// One of them had no mechanical link to it at all before this script:
//
//   apps/installer/VERSION       served publicly at /VERSION; `zenux version --check` fetches
//                                it to tell a customer whether a newer build is published. If
//                                it disagrees with the artifact beside it, that command tells
//                                every up-to-date customer they are out of date, or the
//                                reverse. It happened to match only because a human kept it
//                                matching.
//
// Run after any version change, and before a release build (build-tarball.sh runs it):
//   node scripts/sync-version.mjs           write the derived files
//   node scripts/sync-version.mjs --check   fail if any of them is stale (used by the suite)
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const AUTHORITY = join(ROOT, 'daemon', 'package.json')

export function authoritativeVersion() {
  const v = JSON.parse(readFileSync(AUTHORITY, 'utf8')).version
  if (!/^\d+\.\d+\.\d+$/.test(v || '')) {
    throw new Error(`daemon/package.json version is not a plain semver triple: ${JSON.stringify(v)}`)
  }
  return v
}

/** [path, expected contents] for every derived file. */
function derived(version) {
  return [
    [join(ROOT, 'apps', 'installer', 'VERSION'), `${version}\n`],
  ]
}

export function check(version = authoritativeVersion()) {
  const stale = []
  for (const [file, want] of derived(version)) {
    const got = existsSync(file) ? readFileSync(file, 'utf8') : null
    if (got !== want) stale.push(file)
  }
  return stale
}

export function write(version = authoritativeVersion()) {
  const wrote = []
  for (const [file, want] of derived(version)) {
    if (!existsSync(file) || readFileSync(file, 'utf8') !== want) {
      writeFileSync(file, want)
      wrote.push(file)
    }
  }
  return wrote
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop())) {
  const version = authoritativeVersion()
  if (process.argv.includes('--check')) {
    const stale = check(version)
    if (stale.length) {
      console.error(`[version] STALE against daemon/package.json (${version}):`)
      for (const f of stale) console.error(`  ${f.slice(ROOT.length + 1)}`)
      console.error('[version] run: node scripts/sync-version.mjs')
      process.exit(1)
    }
    console.log(`[version] ${version} — every derived file agrees`)
  } else {
    const wrote = write(version)
    console.log(`[version] authority: daemon/package.json = ${version}`)
    if (wrote.length === 0) console.log('[version] every derived file was already current')
    for (const f of wrote) console.log(`  wrote ${f.slice(ROOT.length + 1)}`)
  }
}
