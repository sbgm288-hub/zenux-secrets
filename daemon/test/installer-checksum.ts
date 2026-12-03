// Guards #98: install.sh/zenux-cli.sh must verify the downloaded tarball against its
// published SHA-256 before extracting it. Extracts the verification block VERBATIM from
// install.sh by marker (so the test can't drift from what ships — same technique as the
// PowerShell installer's settings-merge test), asserts both scripts carry byte-identical
// copies, then exercises it against a real local file:// download with a genuine, a
// tampered, and a missing checksum. Hermetic: no network, no daemon, temp files only.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { execSync, spawnSync } from 'child_process'

const root = path.resolve(__dirname, '..', '..')
const installSh = path.join(root, 'apps', 'installer', 'install.sh')
const cliSh = path.join(root, 'apps', 'installer', 'zenux-cli.sh')

const BEGIN = '# --- BEGIN CHECKSUM VERIFY (#98) ---'
const END = '# --- END CHECKSUM VERIFY (#98) ---'

function extractBlock(src: string): string {
  const lines = src.split('\n')
  const start = lines.findIndex(l => l.trim() === BEGIN)
  const stop = lines.findIndex(l => l.trim() === END)
  if (start === -1 || stop === -1 || stop <= start) {
    throw new Error(`checksum-verify markers not found in ${src.length} byte source`)
  }
  return lines.slice(start, stop + 1).join('\n')
}

let pass = 0, fail = 0
function check(ok: boolean, label: string) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`)
  ok ? pass++ : fail++
}

const installSrc = fs.readFileSync(installSh, 'utf8')
const cliSrc = fs.readFileSync(cliSh, 'utf8')
const block = extractBlock(installSrc)
check(block.length > 0, 'checksum-verify block found in install.sh')
check(extractBlock(cliSrc) === block, 'install.sh and zenux-cli.sh carry a byte-identical checksum-verify block')

// Run the extracted block standalone: predefine $tmp/$URL/$SHA_CMD-free env, matching
// how it appears in situ (after `tmp=$(mktemp -d)` and `curl ... -o "$tmp/z.tgz"`).
function runBlock(tarballBytes: Buffer, checksumOverride: string | null | 'missing') {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-checksum-test-'))
  const upstream = path.join(work, 'upstream')
  fs.mkdirSync(upstream)
  const tmp = path.join(work, 'tmp')
  fs.mkdirSync(tmp)

  const tarballPath = path.join(upstream, 'zenux-daemon.tgz')
  fs.writeFileSync(tarballPath, tarballBytes)
  fs.copyFileSync(tarballPath, path.join(tmp, 'z.tgz'))

  const realHash = execSync(`sha256sum "${tarballPath}"`).toString().trim().split(/\s+/)[0]
  if (checksumOverride !== 'missing') {
    const hashLine = checksumOverride ?? `${realHash}  zenux-daemon.tgz`
    fs.writeFileSync(path.join(upstream, 'zenux-daemon.tgz.sha256'), hashLine + '\n')
  }

  const script = `set -euo pipefail\ntmp="${tmp}"\nURL="file://${upstream}/zenux-daemon.tgz"\n${block}\n`
  const r = spawnSync('bash', ['-c', script], { encoding: 'utf8' })
  fs.rmSync(work, { recursive: true, force: true })
  return r
}

const good = runBlock(Buffer.from('a legit bundle\n'), null)
check(good.status === 0 && /checksum verified/.test(good.stdout), 'matching checksum: verification passes and extraction proceeds')

const tampered = runBlock(Buffer.from('a legit bundle\n'), 'deadbeef'.repeat(8) + '  zenux-daemon.tgz')
check(tampered.status !== 0 && /checksum mismatch/.test(tampered.stderr), 'tampered bundle: verification fails closed, no false pass')

const missing = runBlock(Buffer.from('a legit bundle\n'), 'missing')
check(missing.status !== 0, 'no checksum published: verification fails closed rather than skipping silently')

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail === 0 ? 0 : 1)
