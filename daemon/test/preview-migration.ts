// #245: 273 vault entries carried a preview in the pre-#53 format, which keeps the first
// TWELVE characters of the secret plus the last four — `AKIAH9TB68KE••••9RNU` is twelve of an
// AWS key's twenty, sitting in a UI whose whole promise is that it never shows you the secret.
//
// The preview is derived data, not stored data: the plaintext is in the vault, so the correct
// mask can be recomputed. What this file guards is the two ways that could go wrong — leaving
// an over-revealing preview in place, and destroying a preview on an entry that cannot be
// decrypted, which would take away the only human-readable handle on a credential the user
// may still need to find.
import * as crypto from 'crypto'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

process.env.ZENUX_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-preview-'))
const vault = require('../lib/vault')
const DB = path.join(process.env.ZENUX_DIR!, 'vault.db')

const readDb = (): Record<string, any> => JSON.parse(fs.readFileSync(DB, 'utf8'))
const writeDb = (db: Record<string, any>) => fs.writeFileSync(DB, JSON.stringify(db))

// The pre-#53 mask, reproduced exactly as it was.
const legacyMask = (v: string) => v.slice(0, 12) + '••••••' + v.slice(-4)

const awsKey = 'AKIA' + crypto.randomBytes(8).toString('hex').toUpperCase().slice(0, 16)
const ghKey = 'ghp_' + crypto.randomBytes(18).toString('hex')
const shortSecret = 'sk_短' + crypto.randomBytes(3).toString('hex')   // < 16 chars

const tAws = vault.issue(awsKey, 'AWS Access Key', null, { preview: legacyMask(awsKey), secretLength: awsKey.length })
const tGh = vault.issue(ghKey, 'GitHub Token', 'github.com', { preview: legacyMask(ghKey), secretLength: ghKey.length })
const tShort = vault.issue(shortSecret, 'Generic Secret', null, { preview: legacyMask(shortSecret), secretLength: shortSecret.length })
const tCurrent = vault.issue('sk-ant-api03-' + crypto.randomBytes(20).toString('hex'), 'Anthropic API Key', 'api.anthropic.com',
  { preview: 'sk-a' + '•'.repeat(8) + 'beef', secretLength: 53 })

const previewOf = (t: string): string => vault.meta(t)?.preview ?? ''

check(previewOf(tAws).startsWith(awsKey.slice(0, 12)), 'setup: the AWS entry starts out revealing 12 characters')

// An entry we deliberately corrupt so it cannot be decrypted — the skip path.
{
  const db = readDb()
  db[tGh].enc = 'ZGVhZGJlZWY=.' + Buffer.from('nope').toString('base64') + '.' + Buffer.from('nope').toString('base64')
  writeDb(db)
}
const ghPreviewBefore = previewOf(tGh)

const r = vault.migrateStalePreviews()

check(r.rewritten === 2, `two readable stale entries are rewritten (got ${r.rewritten})`)
check(r.skipped === 1, `the undecryptable entry is skipped, not cleared (got ${r.skipped})`)

// ── the defect: over-revealing previews are gone ────────────────────────────
check(previewOf(tAws) === awsKey.slice(0, 4) + '•'.repeat(8) + awsKey.slice(-4),
  'the AWS preview now keeps 4 and 4, not 12 and 4')
check(!previewOf(tAws).includes(awsKey.slice(0, 12)),
  'the first twelve characters of the key are no longer in the preview')

// A secret shorter than 16 chars is fully redacted by the current rule — the legacy mask
// would have shown nearly all of it.
check(previewOf(tShort) === '•'.repeat(8),
  'a short secret is fully redacted, per the #53 rule')

// ── what must NOT change ───────────────────────────────────────────────────
check(previewOf(tGh) === ghPreviewBefore,
  'an entry that cannot be decrypted keeps its old preview rather than losing it')
check(previewOf(tCurrent) === 'sk-a' + '•'.repeat(8) + 'beef',
  'an entry already in the current format is untouched')
check(vault.resolve(tAws) === awsKey && vault.resolve(tShort) === shortSecret,
  'every secret still decrypts to exactly its original value')

// ── idempotent: it runs at every daemon boot ───────────────────────────────
const again = vault.migrateStalePreviews()
check(again.rewritten === 0, 'a second run rewrites nothing — safe to run on every start')
// The undecryptable entry is retried each time, on purpose: its preview is still the legacy
// shape, and if the entry becomes readable again (a #115 metadata mismatch resolved by a
// rotation, say) it should be migrated then rather than staying over-revealing forever.
check(again.scanned === 1 && again.skipped === 1,
  'the entry that could not be read is retried on the next run, not written off')

fs.rmSync(process.env.ZENUX_DIR!, { recursive: true, force: true })
console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail === 0 ? 0 : 1)
