// #305 — no surface may send a user to an address the loopback guard rejects.
//
// The guard was narrowed to literal loopback addresses (`localhost` and `*.localhost` are
// resolvable NAMES; a literal address is not, so those are the shapes an attacker can influence).
// That change was correct and shipped. What did not ship with it was any update to the strings
// that tell a human where to go — so `http://localhost:14323`, the address in the README, in
// ARCHITECTURE.md, in CLAUDE.md four times, and in the daemon's own startup line, began
// returning 403.
//
// Measured on a clean container install of the shipped artifact: every step of the customer
// journey passed except this one. The installer worked, `zenux verify` passed, interception was
// proven — and then the one surface that tells a user it worked returned 403. A stranger
// following the README had no way to distinguish that from the product being broken.
//
// The fix was three strings. The reason it stayed broken is that nothing connected the guard to
// the strings, so this test is the actual deliverable: it fails if anyone changes either side
// without the other, in code or in docs.

import * as fs from 'fs'
import * as path from 'path'
import { Checker } from './_util'

export function run(): Checker {
  const c = new Checker()
  const { isLocalName, hostnameOf } = require('../lib/localguard') as typeof import('../lib/localguard')
  const repo = path.resolve(__dirname, '..', '..')

  // 1. The guard itself, asserted directly so the intent is pinned and not merely implied.
  c.ok(isLocalName('127.0.0.1:14323'), 'the IPv4 loopback literal is accepted')
  c.ok(isLocalName('[::1]:14323'), 'the IPv6 loopback literal is accepted')
  c.ok(!isLocalName('localhost:14323'), 'the `localhost` NAME is rejected — it is resolvable')
  c.ok(!isLocalName('app.zenux.localhost:14323'), 'a *.localhost name is rejected')
  c.ok(!isLocalName('0.0.0.0:14323'), '0.0.0.0 is rejected — it was never a loopback address')
  c.ok(!isLocalName('evil.example:14323'), 'an attacker-controlled Host is rejected (rebinding)')

  // 2. Every :14323 URL a human is pointed at must survive that guard.
  //
  // Deliberately scoped to URLs carrying the port. Prose that says a browser blocks
  // `ws://localhost` from a public origin is describing Private Network Access — a true
  // statement about browsers, not an instruction, and rewriting it would damage the docs.
  const files = [
    'README.md',
    'docs/ARCHITECTURE.md',
    'daemon/demo/README.md',
    'daemon/znxr-daemon.ts',
    'apps/installer/zenux',
  ]
  // Matches a literal port AND the template/shell forms the code actually uses — `${PORT}` in
  // the daemon's startup line, `$PORT` in the installer's `zenux` script. The first version of
  // this test only matched `:14323`, so reverting the startup line to `localhost` did not fail
  // it: it could not catch the one regression it was written for. Fail-first is why that
  // surfaced instead of shipping as a green decoration.
  const urlRe = /https?:\/\/([A-Za-z0-9._\-\[\]]+):(?:14323|\$\{PORT\}|\$PORT)/g

  let scanned = 0
  const offenders: string[] = []
  for (const rel of files) {
    const full = path.join(repo, rel)
    let text: string
    try { text = fs.readFileSync(full, 'utf8') } catch { continue }
    scanned++
    for (const m of text.matchAll(urlRe)) {
      const host = m[1]
      // `${PORT}`-style template literals resolve to a real host at runtime; the literal host
      // is what matters here.
      if (!isLocalName(`${host}:14323`)) offenders.push(`${rel}: ${m[0]}`)
    }
  }

  c.ok(scanned >= 5, `scanned the surfaces that point a user somewhere (${scanned} files)`)
  c.ok(
    offenders.length === 0,
    offenders.length === 0
      ? 'every :14323 address a user is given passes the loopback guard'
      : `these send users to an address the guard rejects: ${offenders.join(' | ')}`,
  )

  // 3. hostnameOf must strip the port before the set lookup, or the whole check is decorative.
  c.ok(hostnameOf('127.0.0.1:14323') === '127.0.0.1', 'hostnameOf strips a v4 port')
  c.ok(hostnameOf('[::1]:14323') === '[::1]', 'hostnameOf keeps the v6 brackets and strips the port')

  return c
}
