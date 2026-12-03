#!/usr/bin/env node
// Writes THIRD-PARTY-NOTICES: the license text of every third-party component that ships
// inside zenux-daemon.tgz. Minified bundles drop license comments, so the texts travel in
// this file instead (MIT and BSD-3-Clause both require the notice to go with the copy).
//
// What ships, and where it comes from:
//   ws                      bundled into znxr-daemon.js            (daemon/node_modules)
//   react, react-dom,       bundled into dashboard-dist/assets/*  (apps/dashboard/node_modules)
//   scheduler
//   Go standard library     statically linked into znxr-hook-*    (GOROOT/LICENSE)
//
//   node scripts/third-party-notices.mjs           write THIRD-PARTY-NOTICES
//   node scripts/third-party-notices.mjs --check   exit 1 if it is stale (build-tarball.sh)
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const OUT = join(ROOT, 'THIRD-PARTY-NOTICES')

const NPM = [
  ['ws', 'daemon'],
  ['react', 'apps/dashboard'],
  ['react-dom', 'apps/dashboard'],
  ['scheduler', 'apps/dashboard'],
]

function npmEntry(name, dir) {
  const base = join(ROOT, dir, 'node_modules', name)
  const pkg = JSON.parse(readFileSync(join(base, 'package.json'), 'utf8'))
  const licFile = ['LICENSE', 'LICENSE.md', 'LICENSE.txt'].map(f => join(base, f)).find(existsSync)
  if (!licFile) throw new Error(`${name}: no LICENSE file in ${base}`)
  return {
    title: `${name} ${pkg.version} (${pkg.license})`,
    source: `https://www.npmjs.com/package/${name}`,
    text: readFileSync(licFile, 'utf8').trim(),
  }
}

function goEntry() {
  const goBin = process.env.GO_BIN || 'go'
  const goroot = execFileSync(goBin, ['env', 'GOROOT'], { encoding: 'utf8' }).trim()
  return {
    title: 'Go standard library (BSD-3-Clause)',
    source: 'https://go.dev/LICENSE',
    text: readFileSync(join(goroot, 'LICENSE'), 'utf8').trim(),
  }
}

export function render() {
  const entries = [...NPM.map(([n, d]) => npmEntry(n, d)), goEntry()]
  const head = [
    'THIRD-PARTY NOTICES',
    '',
    'Zenux Secrets is MIT-licensed (see LICENSE). The release bundle (zenux-daemon.tgz) also',
    'contains the third-party components below, each under its own license.',
    '',
  ].join('\n')
  const body = entries.map(e => [
    '='.repeat(78),
    e.title,
    e.source,
    '='.repeat(78),
    '',
    e.text,
    '',
  ].join('\n')).join('\n')
  return `${head}\n${body}`
}

const check = process.argv.includes('--check')
const want = render()
if (check) {
  const got = existsSync(OUT) ? readFileSync(OUT, 'utf8') : null
  if (got !== want) {
    console.error('[notices] THIRD-PARTY-NOTICES is stale — run: node scripts/third-party-notices.mjs')
    process.exit(1)
  }
  console.log('[notices] THIRD-PARTY-NOTICES is current')
} else {
  writeFileSync(OUT, want)
  console.log(`[notices] wrote ${OUT}`)
}
