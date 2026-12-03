// #308 — losing vault.key must never silently mint a new one.
//
// Reproduced on a clean install of the shipped 0.2.4 artifact: delete `vault.key` while
// `vault.db` still holds entries, and the next issue() creates a FRESH key. The same
// credential then tokenizes to a different value, every ZNXR_ token already written into the
// user's files points at ciphertext sealed under a key that no longer exists, and the plaintext
// is unrecoverable. `zenux verify` still printed PASS 18/18, because it mints its own canary
// and that canary round-trips perfectly under the new key — the gate was testing the new world
// and reporting on the old one.
//
// This is not a confidentiality bug. It is silent, irreversible destruction of the user's
// credentials with false-healthy reporting, which for a client is the worse of the two.
//
// The neighbouring failure modes are handled correctly, which is what makes this the outlier:
// a corrupted vault.db fails closed and preserves the damage; a TRUNCATED vault.key fails
// closed. Only a MISSING key mints. Truncated is caught because something tried to use it and
// the length check failed; missing is not, because nothing looks before creating.
//
// The fix is a refusal, not a repair: there is nothing to repair. If the key is gone the
// entries are gone with it, and the only correct behaviour is to say so loudly instead of
// quietly starting a second vault on top of the first.


import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker, rnd } from './_util'

export function run(): Checker {
  const c = new Checker()

function withVault<T>(fn: (dir: string, v: typeof import('../lib/vault')) => T): T {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-keyloss-'))
  const prev = process.env.ZENUX_DIR
  process.env.ZENUX_DIR = dir
  delete require.cache[require.resolve('../lib/vault')]
  try {
    return fn(dir, require('../lib/vault') as typeof import('../lib/vault'))
  } finally {
    if (prev === undefined) delete process.env.ZENUX_DIR
    else process.env.ZENUX_DIR = prev
    delete require.cache[require.resolve('../lib/vault')]
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

// A fresh install has no vault.db and no vault.key. That path must keep working, or the fix
// has broken every first run — so this is asserted first, deliberately.
withVault((dir, v) => {
  const secret = 'ghp_' + rnd(36)
  const token = v.issue(secret, 'GitHub Token', null, {})
  c.ok(/^ZNXR_[0-9a-f]{24}$/.test(token), 'fresh install: a key is created and issue() works')
  c.ok(fs.existsSync(path.join(dir, 'vault.key')), 'fresh install: vault.key was created')
  c.ok(v.resolve(token) === secret, 'fresh install: the token round-trips')
})

// The regression itself.
withVault((dir, v) => {
  const secret = 'ghp_' + rnd(36)
  const first = v.issue(secret, 'GitHub Token', null, {})
  const keyBefore = fs.readFileSync(path.join(dir, 'vault.key'), 'utf8')
  c.ok(v.resolve(first) === secret, 'baseline: the credential is retrievable')

  // The user's file now contains `first`. The key disappears: a restore that skipped
  // dotfiles, a sync tool, a cleanup script, a partial disk failure — or an attacker at the
  // agent's UID, for whom this is a one-command destruction primitive.
  fs.unlinkSync(path.join(dir, 'vault.key'))

  // Same module instance would serve a cached key, which is not what a new hook process sees.
  delete require.cache[require.resolve('../lib/vault')]
  const v2 = require('../lib/vault') as typeof import('../lib/vault')

  let threw: Error | null = null
  let second = ''
  try { second = v2.issue(secret, 'GitHub Token', null, {}) } catch (e) { threw = e as Error }

  c.ok(threw !== null || second === '',
    'issuing with a missing key over a populated vault does NOT succeed')
  c.ok(threw?.name === 'VaultKeyMissingError',
    `the failure names the actual cause (got ${threw?.name ?? 'no throw'})`)

  const keyRecreated = fs.existsSync(path.join(dir, 'vault.key'))
  c.ok(!keyRecreated, 'no replacement key was minted')
  if (keyRecreated) {
    c.ok(fs.readFileSync(path.join(dir, 'vault.key'), 'utf8') === keyBefore,
      'if a key exists it is the ORIGINAL, not a new one')
  }

  // The token in the user's file must not silently start meaning something else.
  c.ok(second !== first || second === '',
    'the same credential does not quietly acquire a different token')

  // And the original entry must still be there to recover from a restored key.
  const db = JSON.parse(fs.readFileSync(path.join(dir, 'vault.db'), 'utf8'))
  c.ok(Object.prototype.hasOwnProperty.call(db, first),
    'the original entry is left intact for recovery once the key is restored')
})

// Restoring the key must restore access — the refusal has to be recoverable, or it is just a
// different flavour of data loss.
withVault((dir, v) => {
  const secret = 'ghp_' + rnd(36)
  const token = v.issue(secret, 'GitHub Token', null, {})
  const keyPath = path.join(dir, 'vault.key')
  const saved = fs.readFileSync(keyPath, 'utf8')
  fs.unlinkSync(keyPath)
  fs.writeFileSync(keyPath, saved, { mode: 0o600 })

  delete require.cache[require.resolve('../lib/vault')]
  const v3 = require('../lib/vault') as typeof import('../lib/vault')
  c.ok(v3.resolve(token) === secret, 'restoring the key restores access to every entry')
})

  return c
}
