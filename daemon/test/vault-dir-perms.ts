// #123: an older install can leave ~/.zenux group-writable (0775) — a same-group user could
// then create/rename/unlink files in the dir (symlink pre-plant against vault.db/vault.key,
// lock-file DoS). mkdirSync's `mode` is a no-op once the dir exists, so it never self-heals.
// Proves any vault operation forces the dir back to 0700, not just first creation.
// POSIX permission bits only — run.ts's standalone loop always runs this on the Linux/macOS
// verification host (see the vault.key 0600 note in test-core.ts for the Windows caveat).
import * as fs from 'fs'

const DIR = process.env.ZENUX_DIR
if (!DIR) { console.log('FAIL setup: ZENUX_DIR not set'); process.exit(1) }

fs.chmodSync(DIR, 0o775)
const before = fs.statSync(DIR).mode & 0o777
if (before !== 0o775) {
  console.log(`FAIL setup: expected dir at 0775 before test, got ${before.toString(8)}`)
  process.exit(1)
}

// eslint-disable-next-line @typescript-eslint/no-var-requires
const vault = require('../lib/vault')
vault.issue('fake-secret-for-vault-dir-perms-test', 'test')

const after = fs.statSync(DIR).mode & 0o777
const ok = after === 0o700
console.log(`${ok ? 'PASS' : 'FAIL'}  ~/.zenux forced back to 0700 after being left 0775 (got ${after.toString(8)})`)
process.exit(ok ? 0 : 1)
