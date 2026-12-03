// Regression: plaintext restoration is an interactive recovery action, never a
// non-interactive agent capability. The test uses a synthetic secret only.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { spawnSync } from 'child_process'

const dir = process.env.ZENUX_DIR || fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-restore-guard-'))
process.env.ZENUX_DIR = dir
// Import after ZENUX_DIR is fixed; vault resolves its storage location at load time.
// eslint-disable-next-line @typescript-eslint/no-var-requires
const vault = require('../lib/vault') as typeof import('../lib/vault')
const fake = 'ZENUX_TEST_SECRET_RESTORE_GUARD'
const token = vault.issue(fake, 'test', '127.0.0.1')
const file = path.join(dir, 'tokenized.env')
fs.writeFileSync(file, `KEY=${token}\n`, { mode: 0o600 })

const tsNode = require.resolve('ts-node/dist/bin.js')
const r = spawnSync(process.execPath, [tsNode, '--transpile-only', require.resolve('../znxr-restore.ts'), file], {
  input: '', encoding: 'utf8', env: { ...process.env, ZENUX_DIR: dir },
})
const unchanged = fs.readFileSync(file, 'utf8') === `KEY=${token}\n`
if (r.status !== 2 || !unchanged || (r.stdout + r.stderr).includes(fake)) {
  console.error('FAIL restore must refuse non-interactive plaintext release')
  console.error({ status: r.status, stdout: r.stdout, stderr: r.stderr, unchanged })
  process.exit(1)
}
console.log('PASS restore refuses non-interactive plaintext release')
