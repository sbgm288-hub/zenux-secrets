// Security regression for #274: Zenux emits 128-bit AES-GCM tags, so decryptors must
// refuse a stored entry whose tag was truncated. Without an explicit authTagLength,
// Node accepts shorter GCM tags and silently reduces the authentication margin.
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

let pass = 0, fail = 0
function check(ok: boolean, label: string) {
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${label}`)
  ok ? pass++ : fail++
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-gcm-tag-'))
const previousDir = process.env.ZENUX_DIR
process.env.ZENUX_DIR = dir

try {
  // Modules read ZENUX_DIR at import time; this standalone tranche provides a fresh process.
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const vault = require('../lib/vault') as typeof import('../lib/vault')
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const keyring = require('../lib/keyring') as typeof import('../lib/keyring')

  const secret = ['s', 'k', '-ant-api03-', 'G'.repeat(32)].join('')
  const token = vault.issue(secret, 'Anthropic API Key', 'api.anthropic.com')
  const dbPath = path.join(dir, 'vault.db')
  const originalDb = fs.readFileSync(dbPath, 'utf8')

  const vaultAcceptsTag = (mutate: (tag: string) => string): boolean => {
    const db = JSON.parse(originalDb)
    const parts = db[token].enc.split(':')
    parts[1] = mutate(parts[1])
    db[token].enc = parts.join(':')
    fs.writeFileSync(dbPath, JSON.stringify(db))
    return vault.resolve(token) === secret
  }

  check(!vaultAcceptsTag(tag => tag.slice(0, 8)), 'vault refuses a 4-byte GCM tag (#274)')
  check(!vaultAcceptsTag(tag => tag.slice(0, 16)), 'vault refuses an 8-byte GCM tag (#274)')
  check(!vaultAcceptsTag(() => 'z'.repeat(32)), 'vault refuses malformed non-hex tag material (#274)')
  check(!vaultAcceptsTag(tag => (tag[0] === '0' ? '1' : '0') + tag.slice(1)),
    'vault refuses a modified full-length GCM tag')
  fs.writeFileSync(dbPath, originalDb)
  check(vault.resolve(token) === secret, 'vault still accepts its original 16-byte GCM tag')

  const master = Buffer.alloc(32, 0x47)
  const passphrase = 'isolated test passphrase'
  keyring.seal(master, passphrase)
  const sealedPath = path.join(dir, 'vault.key.enc')
  const originalSealed = fs.readFileSync(sealedPath, 'utf8')

  const keyringAcceptsTag = (mutate: (tag: string) => string): boolean => {
    const blob = JSON.parse(originalSealed)
    blob.tag = mutate(blob.tag)
    fs.writeFileSync(sealedPath, JSON.stringify(blob))
    try { return keyring.unseal(passphrase).equals(master) } catch { return false }
  }

  check(!keyringAcceptsTag(tag => tag.slice(0, 8)), 'keyring refuses a 4-byte GCM tag (#274)')
  check(!keyringAcceptsTag(tag => tag.slice(0, 16)), 'keyring refuses an 8-byte GCM tag (#274)')
  check(!keyringAcceptsTag(() => 'z'.repeat(32)), 'keyring refuses malformed non-hex tag material (#274)')
  check(!keyringAcceptsTag(tag => (tag[0] === '0' ? '1' : '0') + tag.slice(1)),
    'keyring refuses a modified full-length GCM tag')
  fs.writeFileSync(sealedPath, originalSealed)
  check(keyring.unseal(passphrase).equals(master), 'keyring still accepts its original 16-byte GCM tag')
} finally {
  if (previousDir === undefined) delete process.env.ZENUX_DIR
  else process.env.ZENUX_DIR = previousDir
  fs.rmSync(dir, { recursive: true, force: true })
}

console.log(`\n${pass}/${pass + fail} passed`)
process.exit(fail === 0 ? 0 : 1)
