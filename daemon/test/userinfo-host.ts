// #244 — a credential embedded in a URL's userinfo must never become its own bound host.
//
// `HOST_RE` used to be /https?:\/\/([^/:\s"'@]+)/gi, whose class simply stopped at the `@`
// instead of skipping the userinfo. On `https://<token>@github.com/x/y` the capture group
// therefore matched the CREDENTIAL and `intendedHost()` returned it. Two consequences, both
// proven below:
//
//   1. `allowedHost` lives in plain JSON next to the ciphertext, OUTSIDE the GCM tag, so the
//      raw secret was written into vault.db in cleartext — the one thing the product
//      promises never happens — and rendered in the dashboard as "Bound host"
//      (apps/dashboard/src/components/TokenDetail.tsx).
//   2. The token was bound to a host that can never match, so the tokenized git command
//      failed REFUSED_HOST_MISMATCH instead of resolving at github.com.
//
// `git clone` / `git remote set-url https://TOKEN@github.com/...` is the most common way a
// GitHub token appears in a shell command, so this is a routine input, not an exotic one.
//
// The whole-vault scan in G-244.3 is deliberately field-agnostic: it greps the serialized
// vault for the raw secret rather than checking `allowedHost` specifically, so a future field
// that leaks the plaintext the same way fails this test too.
//
// Fake secrets are fragment-assembled at call time (mirrors lib/patterns SAFETY NOTE) so this
// source never holds a contiguous credential shape and cannot self-trip the live hook.

import * as fs from 'fs'
import * as path from 'path'
import { Checker, rnd } from './_util'
import * as vault from '../lib/vault'
import { findSecrets, intendedHost, type Match } from '../lib/patterns'

const findType = (ms: Match[], type: string) => ms.find(m => m.type === type)

export function run(): Checker {
  const c = new Checker()

  // A host-less detector is required to reach the bug at all: intendedHost() returns m.host
  // early for any detector with a canonical provider host (#93), so Anthropic/OpenAI/Stripe
  // and friends are structurally immune. GitHub is the flagship reachable case.
  const ghToken = 'gh' + 'p' + '_' + rnd(36)

  // ── G-244.1 — userinfo is skipped; the real host wins.
  {
    const cmd = `git remote set-url origin https://${ghToken}@github.com/acme/widgets`
    const m = findType(findSecrets(cmd), 'GitHub Token')
    c.ok(!!m, 'G-244.1a GitHub token detected in a git remote URL')
    const host = m ? intendedHost(cmd, m) : null
    c.ok(host === 'github.com',
      `G-244.1b token in URL userinfo binds to github.com (got ${JSON.stringify(host)})`)
    // Case-insensitive on purpose: intendedHost() lowercases whatever it returns, so a
    // byte-exact `!==` compare passes even while the bug is live. What actually landed in
    // vault.db was the CASE-FOLDED credential — for an all-uppercase shape like an AWS
    // access key ID that is a byte-recoverable leak, and for a mixed-case token it is the
    // full character sequence minus case. Compare folded or this assertion proves nothing.
    c.ok(host !== ghToken.toLowerCase(),
      'G-244.1c the bound host is not the credential itself (case-folded compare)')
  }

  // ── G-244.2 — the ordinary no-userinfo URL still binds the same way it always did.
  {
    const cmd = `curl https://api.example.com -H "authorization: bearer ${ghToken}"`
    const m = findType(findSecrets(cmd), 'GitHub Token')
    c.ok(!!m && intendedHost(cmd, m) === 'api.example.com',
      'G-244.2 a host-less token with one plain co-located URL still binds to that URL')
  }

  // ── G-244.3 — after issuing the token, the raw secret appears NOWHERE in vault.db.
  // This is the assertion that actually pins the security claim; the host check above only
  // pins the mechanism.
  {
    const cmd = `git clone https://${ghToken}@github.com/acme/widgets.git`
    const m = findType(findSecrets(cmd), 'GitHub Token')
    c.ok(!!m, 'G-244.3a GitHub token detected in a git clone URL')
    if (m) {
      const token = vault.issue(m.value, m.type, intendedHost(cmd, m), {
        preview: 'gh' + 'p' + '_' + '•'.repeat(8), secretLength: m.value.length,
        caughtVia: 'Bash', field: 'command', project: 'test',
      })
      c.ok(token.startsWith('ZNXR_'), 'G-244.3b a ZNXR_ token was issued')

      const dbPath = path.join(process.env.ZENUX_DIR as string, 'vault.db')
      const raw = fs.existsSync(dbPath) ? fs.readFileSync(dbPath, 'utf8') : ''
      c.ok(raw.length > 0, 'G-244.3c vault.db was written')
      // Folded compare, same reason as G-244.1c: the leak wrote the LOWERCASED credential,
      // which a byte-exact includes() misses entirely.
      c.ok(!raw.toLowerCase().includes(ghToken.toLowerCase()),
        'G-244.3d the credential appears 0 times anywhere in vault.db, case-insensitive')
    }
  }

  // ── G-244.4 — a userinfo URL with an explicit user:password pair is skipped too, so the
  // password half can never be mistaken for the host either.
  {
    const cmd = `git push https://svc:${rnd(20)}@git.internal.example/repo.git ${ghToken}`
    const m = findType(findSecrets(cmd), 'GitHub Token')
    const host = m ? intendedHost(cmd, m) : null
    c.ok(host === 'git.internal.example',
      `G-244.4 user:password userinfo is skipped (got ${JSON.stringify(host)})`)
  }

  return c
}
