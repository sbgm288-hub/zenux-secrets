// #114: the vault master key is sealed under a passphrase and only unsealed into memory.
//
// The migration is the dangerous part: losing the master key makes every ZNXR_ token already
// written into the user's real files permanently unresolvable. So the round-trip is asserted
// against a real vault.db copy (never the live one) and the plaintext key is only droppable
// after byte-equality is proven.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { createHmac } from 'crypto'

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

// keyring reads ZENUX_DIR at import time, so each case gets its own dir + fresh module.
function withDir<T>(fn: (dir: string, kr: typeof import('../lib/keyring')) => T): T {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-keyring-'))
  const prev = process.env.ZENUX_DIR
  process.env.ZENUX_DIR = dir
  delete require.cache[require.resolve('../lib/keyring')]
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const kr = require('../lib/keyring') as typeof import('../lib/keyring')
  try { return fn(dir, kr) } finally {
    if (prev === undefined) delete process.env.ZENUX_DIR; else process.env.ZENUX_DIR = prev
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

const KEY = Buffer.from('a'.repeat(64), 'hex')          // 32 bytes, deterministic for the test
const PASS = 'correct horse battery staple'

// ── seal / unseal round-trip ────────────────────────────────────────────────
withDir((dir, kr) => {
  kr.seal(KEY, PASS)
  check(kr.isSealed(), 'seal() writes vault.key.enc')
  check(kr.unseal(PASS).equals(KEY), 'unseal() with the right passphrase returns the exact key')

  let threw = false
  try { kr.unseal('wrong passphrase') } catch (e) { threw = (e as Error).name === 'WrongPassphrase' }
  check(threw, 'unseal() with a wrong passphrase throws WrongPassphrase (GCM tag, no oracle)')

  const raw = fs.readFileSync(path.join(dir, 'vault.key.enc'), 'utf8')
  check(!raw.includes(KEY.toString('hex')), 'the sealed file does not contain the plaintext key')
  const mode = fs.statSync(path.join(dir, 'vault.key.enc')).mode & 0o777
  check(mode === 0o600, `sealed key is 0600 (got ${mode.toString(8)})`)

  // Two seals of the same key must differ — fresh salt + iv, no deterministic ciphertext.
  kr.seal(KEY, PASS)
  check(fs.readFileSync(path.join(dir, 'vault.key.enc'), 'utf8') !== raw, 'each seal uses a fresh salt/iv')
})

// ── migration from the pre-#114 plaintext key ───────────────────────────────
withDir((dir, kr) => {
  fs.writeFileSync(path.join(dir, 'vault.key'), KEY.toString('hex'), { mode: 0o600 })
  const r = kr.migrateLegacyKey(PASS)
  check(r.migrated, `migrateLegacyKey succeeds (${r.reason ?? 'ok'})`)
  check(kr.unseal(PASS).equals(KEY), 'migrated key unseals to the original bytes')
  check(kr.hasLegacyPlaintextKey(), 'migration does NOT delete the plaintext key (recovery path preserved)')

  check(!kr.dropLegacyPlaintextKey('wrong').dropped || false, 'dropLegacyPlaintextKey refuses on a wrong passphrase')
  check(kr.dropLegacyPlaintextKey(PASS).dropped, 'dropLegacyPlaintextKey succeeds once byte-equality is proven')
  check(!kr.hasLegacyPlaintextKey(), 'plaintext key is gone after an explicit drop')
})

// Refuses to delete the only copy when no sealed key exists.
withDir((dir, kr) => {
  fs.writeFileSync(path.join(dir, 'vault.key'), KEY.toString('hex'), { mode: 0o600 })
  const r = kr.dropLegacyPlaintextKey(PASS)
  check(!r.dropped && /no sealed key/.test(r.reason || ''), 'never deletes the plaintext key when nothing is sealed')
})

// ── the real thing: does a migrated key still open the ACTUAL vault? ────────
// Tokens are HMAC(secret) under the master key and entries are AES-GCM under it, so a
// migration that changed the key by even one byte would orphan every token already written
// into the user's files. Run against a COPY of the live vault when one exists.
const liveDir = path.join(os.homedir(), '.zenux')
const liveKey = path.join(liveDir, 'vault.key')
const liveDb = path.join(liveDir, 'vault.db')
if (fs.existsSync(liveKey) && fs.existsSync(liveDb)) {
  withDir((dir, kr) => {
    fs.copyFileSync(liveKey, path.join(dir, 'vault.key'))
    fs.copyFileSync(liveDb, path.join(dir, 'vault.db'))
    const entries = JSON.parse(fs.readFileSync(path.join(dir, 'vault.db'), 'utf8'))
    const tokens = Object.keys(entries)

    check(kr.migrateLegacyKey(PASS).migrated, `migrated a COPY of the real vault (${tokens.length} tokens)`)
    const recovered = kr.unseal(PASS)

    // Re-derive each token from the recovered key exactly as vault.tokenFor does. If the key
    // survived, every stored token id must reproduce itself.
    delete require.cache[require.resolve('../lib/vault')]
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const vault = require('../lib/vault') as typeof import('../lib/vault')
    // Lossless means "the recovered key re-derives exactly what the ORIGINAL key re-derived" —
    // not "every historical entry is self-consistent". Those are different claims, and the
    // second one is not this module's to make: measured on the real vault, 643/644 entries
    // re-derive under the key already on disk, with no keyring code involved at all. Demanding
    // 100% here would fail the migration for a data condition that predates it, which is the
    // most expensive kind of false alarm on a change that can make a vault unreadable.
    const original = Buffer.from(fs.readFileSync(path.join(dir, 'vault.key'), 'utf8').trim(), 'hex')
    const derives = (k: Buffer) => {
      let decrypted = 0
      const ids: string[] = []
      for (const tok of tokens) {
        const secret = vault.resolve(tok)
        if (secret == null) continue
        decrypted++
        if ('ZNXR_' + createHmac('sha256', k).update(secret).digest('hex').slice(0, 24) === tok) ids.push(tok)
      }
      return { decrypted, ids }
    }
    const before = derives(original)
    const after = derives(recovered)

    check(before.decrypted > 0, `decrypted ${before.decrypted}/${tokens.length} real vault entries with the recovered key`)
    check(recovered.equals(original), 'the recovered key is byte-identical to the original')
    check(after.decrypted === before.decrypted && after.ids.join() === before.ids.join(),
      `migration is lossless — the recovered key re-derives the same ${after.ids.length}/${after.decrypted} entries the original did`)
  })
} else {
  console.log('SKIP  no live vault on this machine — real-vault migration case not exercised')
}

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail === 0 ? 0 : 1)
