// The two installer warnings added after the first real Windows install (2026-12-04): an
// older SQLite vault.db in ~/.zenux, and an older daemon still answering on the port. Both
// made the installer print success while `zenux verify` failed 13 of 20 checks.

import * as crypto from 'crypto'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker } from './_util'

export function run(): Checker {
  const c = new Checker()
  const { vaultProblem, foreignDaemon } = require('../znxr-connect') as typeof import('../znxr-connect')
  const dir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-install-checks-'))

  const none = dir()
  c.ok(vaultProblem(none) === null, 'no vault.db yet: no warning (fresh install)')

  const good = dir()
  fs.writeFileSync(path.join(good, 'vault.db'), JSON.stringify({}))
  c.ok(vaultProblem(good) === null, 'a JSON vault object: no warning')

  const sqlite = dir()
  fs.writeFileSync(path.join(sqlite, 'vault.db'), Buffer.concat([Buffer.from('SQLite format 3\0'), crypto.randomBytes(64)]))
  c.ok(/SQLite/.test(vaultProblem(sqlite) || ''), 'an older SQLite vault is named as such')

  const garbage = dir()
  fs.writeFileSync(path.join(garbage, 'vault.db'), '{ not json')
  c.ok(/not valid JSON/.test(vaultProblem(garbage) || ''), 'a damaged vault is reported')

  const arr = dir()
  fs.writeFileSync(path.join(arr, 'vault.db'), '[]')
  c.ok(/not a vault object/.test(vaultProblem(arr) || ''), 'a JSON array is not a vault object')

  c.ok(foreignDaemon(null, '0.3.0') === null, 'nothing answering: not foreign (the health check handles that)')
  c.ok(foreignDaemon({ version: '0.3.0' }, '0.3.0') === null, 'same version: this install')
  c.ok(/0\.2\.9/.test(foreignDaemon({ version: '0.2.9' }, '0.3.0') || ''), 'different version: foreign, and says which')
  c.ok(/does not report/.test(foreignDaemon({}, '0.3.0') || ''), 'no version field: an older build')
  return c
}
