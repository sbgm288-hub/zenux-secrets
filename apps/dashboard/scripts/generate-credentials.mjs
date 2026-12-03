#!/usr/bin/env node
import { createHash, randomBytes } from 'node:crypto'

const tenant = process.argv[2]
const device = process.argv[3]
const valid = value => /^[a-z0-9][a-z0-9_.-]{1,62}$/i.test(value || '')
if (!valid(tenant) || !valid(device)) {
  console.error('usage: npm run credentials -- <tenant-id> <device-id>')
  process.exit(2)
}

const key = () => randomBytes(32).toString('base64url')
const hash = value => createHash('sha256').update(value, 'utf8').digest('hex')
const dashboard = key()
const ingest = key()
const sessionSigning = key()

console.log('Generated once. Store the plaintext values in a password manager; only hashes go to Vercel.')
console.log(`\nDashboard access key (browser):\n${dashboard}`)
console.log(`\nDevice ingest key (daemon):\n${ingest}`)
console.log('\nZENUX_DASHBOARD_KEYS_JSON=')
console.log(JSON.stringify({ [hash(dashboard)]: { tenant } }))
console.log('\nZENUX_INGEST_KEYS_JSON=')
console.log(JSON.stringify({ [hash(ingest)]: { tenant, device } }))
console.log('\nZENUX_SESSION_SIGNING_KEY=')
console.log(sessionSigning)
