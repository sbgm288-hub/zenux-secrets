// Worker process for vault-concurrency.ts (#116). Issues N secrets into the vault at
// process.env.ZENUX_DIR and prints "token secret" pairs, one per line, so the parent can
// verify every entry survived concurrent load-modify-save from sibling workers.
import { issue } from '../lib/vault'

const workerId = process.argv[2]
const count = Number(process.argv[3])

for (let i = 0; i < count; i++) {
  const secret = `concurrency-secret-${workerId}-${i}`
  const token = issue(secret, 'test-fixture')
  process.stdout.write(`${token} ${secret}\n`)
}
