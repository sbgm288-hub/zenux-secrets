// #209 — an unreadable vault must never be mistaken for an empty one, and must never be
// overwritten.
//
// `save()` already carries the right instinct, and earns it with a temp file + fsync +
// atomic rename: "a truncated vault is a silent, irreversible credential lockout, not a
// cache miss." `load()` sat twenty lines above it doing `catch { return {} }`, which
// collapsed permissions errors, truncation and corrupt JSON into exactly the state that
// comment forbids — and because `issue()` is load -> mutate -> save, the very next
// tokenization then wrote a one-entry vault over the damaged file, ATOMICALLY and
// DURABLY. Every ZNXR_ token already sitting in the user's .env files and git history
// died there, with nothing logged.
//
// The asymmetry that matters: refusing to seal a new secret is recoverable. Overwriting
// the vault is not. So every write path has to refuse rather than reinitialise.
//
// A missing file is still legitimately empty — that is a fresh install, not damage.

import * as fs from 'fs'
import * as path from 'path'
import { Checker, rnd } from './_util'
import * as vault from '../lib/vault'

const DIR = process.env.ZENUX_DIR as string
const DB = path.join(DIR, 'vault.db')

const mkSecret = () => 'sk' + '-ant-' + 'api03-' + rnd(40)

// Each damage mode gets a freshly issued token so a failure names the mode that broke.
function seed(c: Checker, label: string): { token: string; secret: string } | null {
  const secret = mkSecret()
  let token = ''
  try {
    token = vault.issue(secret, 'Anthropic API Key', 'api.anthropic.com',
      { preview: 'sk-a••••••••', secretLength: secret.length })
  } catch (e) {
    c.ok(false, `G-209 setup (${label}): issue() threw on a healthy vault — ${(e as Error).message}`)
    return null
  }
  return { token, secret }
}

const damaged = (fn: () => unknown): 'threw' | 'silent' | 'ok' => {
  try {
    const v = fn()
    return v === null || v === undefined || (Array.isArray(v) && v.length === 0) || v === 0 ? 'silent' : 'ok'
  } catch { return 'threw' }
}

export function run(): Checker {
  const c = new Checker()

  // ── G-209.0 — a MISSING vault is still legitimately empty (fresh install).
  {
    fs.rmSync(DB, { force: true })
    let ok = false
    try { ok = vault.size() === 0 } catch { ok = false }
    c.ok(ok, 'G-209.0 a missing vault.db reads as empty without throwing (fresh install)')
  }

  // ── G-209.1 — corrupt JSON must not read as empty.
  {
    const s = seed(c, 'corrupt json')
    if (s) {
      const good = fs.readFileSync(DB)
      fs.writeFileSync(DB, '{ this is not json')
      c.ok(damaged(() => vault.resolve(s.token)) === 'threw',
        'G-209.1a resolve() on a corrupt vault fails loudly instead of returning null')

      // The destruction path: a write after a failed load must NOT reinitialise the file.
      let wrote = false
      try { vault.issue(mkSecret(), 'Anthropic API Key', null, { preview: 'x', secretLength: 50 }); wrote = true } catch { wrote = false }
      c.ok(!wrote, 'G-209.1b issue() REFUSES to write over a vault that failed to load')

      const after = fs.readFileSync(DB, 'utf8')
      c.ok(after === '{ this is not json',
        'G-209.1c the damaged vault.db is left byte-identical, not replaced with a fresh one')
      fs.writeFileSync(DB, good)
    }
  }

  // ── G-209.2 — a zero-byte vault is damage, not emptiness.
  {
    const s = seed(c, 'zero bytes')
    if (s) {
      const good = fs.readFileSync(DB)
      fs.writeFileSync(DB, '')
      c.ok(damaged(() => vault.resolve(s.token)) === 'threw',
        'G-209.2a a zero-byte vault.db fails loudly rather than reading as empty')
      let wrote = false
      try { vault.issue(mkSecret(), 'Anthropic API Key', null, { preview: 'x', secretLength: 50 }); wrote = true } catch { wrote = false }
      c.ok(!wrote, 'G-209.2b issue() refuses to write over a zero-byte vault')
      fs.writeFileSync(DB, good)
    }
  }

  // ── G-209.3 — an unreadable vault (permissions) is damage too.
  // Skipped as root, where mode 000 does not actually deny a read.
  {
    const s = seed(c, 'perm 000')
    if (s) {
      const good = fs.readFileSync(DB)
      fs.chmodSync(DB, 0o000)
      let readable = true
      try { fs.readFileSync(DB) } catch { readable = false }
      if (readable) {
        c.note(false, 'G-209.3 permissions case skipped — this process can read mode-000 files (running as root?)')
      } else {
        c.ok(damaged(() => vault.resolve(s.token)) === 'threw',
          'G-209.3a an unreadable vault.db fails loudly rather than reading as empty')
      }
      fs.chmodSync(DB, 0o600)
      fs.writeFileSync(DB, good)
    }
  }

  // ── G-209.4 — the damaged file is preserved for recovery before anything else happens.
  {
    const s = seed(c, 'side-file')
    if (s) {
      const good = fs.readFileSync(DB)
      for (const f of fs.readdirSync(DIR)) if (f.startsWith('vault.db.corrupt.')) fs.rmSync(path.join(DIR, f))
      fs.writeFileSync(DB, '{ broken')
      try { vault.resolve(s.token) } catch { /* expected */ }
      const sidecars = fs.readdirSync(DIR).filter(f => f.startsWith('vault.db.corrupt.'))
      c.ok(sidecars.length === 1,
        `G-209.4a the damaged vault is copied aside for recovery (found ${sidecars.length})`)
      if (sidecars.length) {
        c.ok(fs.readFileSync(path.join(DIR, sidecars[0]), 'utf8') === '{ broken',
          'G-209.4b the side-file holds the damaged bytes verbatim')
      }
      fs.writeFileSync(DB, good)
    }
  }

  // ── G-209.5 — a healthy vault still works after all of that.
  {
    const secret = mkSecret()
    let round = false
    try {
      const t = vault.issue(secret, 'Anthropic API Key', 'api.anthropic.com', { preview: 'x', secretLength: secret.length })
      round = vault.resolve(t) === secret
    } catch { round = false }
    c.ok(round, 'G-209.5 a healthy vault still issues and resolves normally')
  }

  return c
}
