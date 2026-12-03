// #115/#304 — migrating a pre-AAD vault must upgrade honest entries and refuse tampered ones.
//
// A legacy entry was sealed with NO additional authenticated data, so `type` and `allowedHost`
// sat in plain JSON beside the ciphertext, editable by any process at the agent's UID. The
// migration re-seals under aadFor(token, type, allowedHost), binding those fields into the GCM
// tag.
//
// The verification before re-sealing is the security-critical half and the reason this test
// exists: without `tokenFor(plaintext) === dbToken`, an attacker could swap ciphertext between
// records and have the migration launder the result into authenticated form — a tampered entry
// would come out the far side looking cryptographically vouched for.
//
// Ported from the shipped 0.2.4 tree, where this code has run on every customer install while
// existing in no commit (#304). It was tested against synthetic legacy vaults before porting;
// this is that test, landed so the behaviour is defended rather than merely present.

import { createCipheriv, createHmac, randomBytes } from 'crypto'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker } from './_util'

export function run(): Checker {
  const c = new Checker()
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-aadmig-'))
  const prev = process.env.ZENUX_DIR
  process.env.ZENUX_DIR = dir
  delete require.cache[require.resolve('../lib/vault')]

  try {
    const keyBuf = randomBytes(32)
    fs.writeFileSync(path.join(dir, 'vault.key'), keyBuf.toString('hex'), { mode: 0o600 })
    const tokenFor = (secret: string) =>
      'ZNXR_' + createHmac('sha256', keyBuf).update(secret).digest('hex').slice(0, 24)

    // pre-#115: sealed with no AAD, and no `aad` marker
    const legacyEncrypt = (plain: string): string => {
      const iv = randomBytes(12)
      const ci = createCipheriv('aes-256-gcm', keyBuf, iv)
      const ct = Buffer.concat([ci.update(plain, 'utf8'), ci.final()])
      return `${iv.toString('hex')}:${ci.getAuthTag().toString('hex')}:${ct.toString('hex')}`
    }
    const mk = (tag: string) => tag + randomBytes(20).toString('hex')
    const [sA, sB, sC, sD] = ['AAAA', 'BBBB', 'CCCC', 'DDDD'].map(mk)
    const [tA, tB, tC, tD] = [sA, sB, sC, sD].map(tokenFor)
    const base = (token: string, enc: string, host: string | null) => ({
      token, type: 'GitHub Token', enc, allowedHost: host,
      created: new Date().toISOString(), lastUsed: null, useCount: 0, secretLength: 44,
    })

    const db: Record<string, unknown> = {
      [tA]: base(tA, legacyEncrypt(sA), null),                 // honest
      [tB]: base(tB, legacyEncrypt(sB), 'github.com'),         // honest, host-bound
      [tC]: base(tC, legacyEncrypt(sD), null),                 // SWAPPED ciphertext — the attack
      [tD]: { ...base(tD, 'unused', null), aad: 1 },           // already migrated
    }
    fs.writeFileSync(path.join(dir, 'vault.db'), JSON.stringify(db, null, 2), { mode: 0o600 })

    const v = require('../lib/vault') as typeof import('../lib/vault')
    const r = v.migrateLegacyAad()
    const after = JSON.parse(fs.readFileSync(path.join(dir, 'vault.db'), 'utf8'))

    c.ok(r.scanned === 3, `an already-migrated entry is not rescanned (scanned ${r.scanned}, want 3)`)
    c.ok(r.migrated === 2, `both honest entries migrated (got ${r.migrated})`)
    c.ok(r.skipped === 1, `the tampered entry was skipped (got ${r.skipped})`)

    c.ok(after[tA].aad === 1, 'honest entry is marked authenticated')
    c.ok(after[tA].enc !== (db[tA] as any).enc, 'honest entry was actually re-sealed')
    c.ok(v.resolve(tA) === sA, 'honest entry still resolves to its exact original plaintext')
    c.ok(after[tB].allowedHost === 'github.com', 'allowedHost survives the migration')
    c.ok(v.resolve(tB) === sB, 'host-bound entry still resolves')

    c.ok(after[tC].aad !== 1, 'the swapped-ciphertext entry was NOT laundered into authenticated form')
    c.ok(after[tC].enc === (db[tC] as any).enc, 'the tampered entry is left byte-identical, not repaired')
    c.ok(after[tD].enc === 'unused', 'the already-migrated entry is untouched')

    const again = v.migrateLegacyAad()
    c.ok(again.migrated === 0 && again.scanned === 1,
      'idempotent — a second run rescans only the still-unmigrated entry and changes nothing')
    c.ok(v.resolve(tA) === sA, 'a second run does not corrupt an already-migrated entry')
  } finally {
    if (prev === undefined) delete process.env.ZENUX_DIR
    else process.env.ZENUX_DIR = prev
    delete require.cache[require.resolve('../lib/vault')]
    fs.rmSync(dir, { recursive: true, force: true })
  }

  return c
}
