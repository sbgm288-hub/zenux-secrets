import assert from 'node:assert/strict'
import { afterEach, test } from 'node:test'
import {
  authenticate,
  authenticateDashboardSession,
  clientFingerprint,
  clearSessionCookie,
  ConfigurationError,
  createDashboardSession,
  credentialHash,
  SESSION_COOKIE,
  SESSION_MAX_AGE_SECONDS,
  sessionCookie,
} from '../api/_lib/auth.js'
import { sanitizeEvent, sanitizeStatus } from '../api/_lib/events.js'
import { keysForTenant, readEvents, takeRateLimit, writeEvents } from '../api/_lib/store.js'

const ORIGINAL = { ...process.env }
afterEach(() => {
  for (const key of Object.keys(process.env)) if (!(key in ORIGINAL)) delete process.env[key]
  Object.assign(process.env, ORIGINAL)
})

test('all Vercel function entrypoints load with their production dependencies', async () => {
  for (const name of ['health', 'ingest', 'audit', 'status', 'vault', 'session']) {
    const module = await import(`../api/${name}.js`)
    assert.equal(typeof module.default, 'function', `${name} must export a default handler`)
  }
})

test('dashboard key is exchanged for a signed HttpOnly session and remains revocable', () => {
  const key = 'k'.repeat(48)
  process.env.ZENUX_SESSION_SIGNING_KEY = 's'.repeat(48)
  process.env.ZENUX_DASHBOARD_KEYS_JSON = JSON.stringify({
    [credentialHash(key)]: { tenant: 'tenant-one' },
  })
  const now = Date.parse('2026-08-14T10:00:00Z')
  const token = createDashboardSession(key, now)
  assert.ok(token)
  const request = { headers: { cookie: `${SESSION_COOKIE}=${token}` } }
  assert.deepEqual(authenticateDashboardSession(request, now + 1000), { tenant: 'tenant-one', device: null })
  assert.equal(authenticateDashboardSession(request, now + SESSION_MAX_AGE_SECONDS * 1000), null)

  const pieces = token.split('.')
  const tampered = `${pieces[0]}.${pieces[1].slice(0, -1)}A.${pieces[2]}`
  assert.equal(authenticateDashboardSession({ headers: { cookie: `${SESSION_COOKIE}=${tampered}` } }, now), null)

  process.env.ZENUX_DASHBOARD_KEYS_JSON = '{}'
  assert.equal(authenticateDashboardSession(request, now + 1000), null, 'removing key hash revokes live sessions')
  assert.match(sessionCookie(token), /HttpOnly; Secure; SameSite=Strict/)
  assert.match(clearSessionCookie(), /Max-Age=0/)
  assert.equal(createDashboardSession(undefined, now), null)
})

test('dashboard APIs do not accept the long-lived key as a bearer credential', () => {
  const key = 'd'.repeat(48)
  process.env.ZENUX_SESSION_SIGNING_KEY = 's'.repeat(48)
  process.env.ZENUX_DASHBOARD_KEYS_JSON = JSON.stringify({
    [credentialHash(key)]: { tenant: 'tenant-one' },
  })
  assert.equal(authenticateDashboardSession({ headers: { authorization: `Bearer ${key}` } }), null)
})

test('client rate-limit identity is keyed and does not retain the IP address', () => {
  process.env.ZENUX_SESSION_SIGNING_KEY = 's'.repeat(48)
  const first = clientFingerprint({ headers: { 'x-vercel-forwarded-for': '203.0.113.9' } })
  const same = clientFingerprint({ headers: { 'x-vercel-forwarded-for': '203.0.113.9' } })
  const other = clientFingerprint({ headers: { 'x-vercel-forwarded-for': '203.0.113.10' } })
  assert.equal(first, same)
  assert.notEqual(first, other)
  assert.doesNotMatch(first, /203\.0\.113/)
})

test('dashboard and ingest credentials resolve only from SHA-256 hashes', () => {
  const key = 'd'.repeat(48)
  process.env.ZENUX_DASHBOARD_KEYS_JSON = JSON.stringify({
    [credentialHash(key)]: { tenant: 'tenant-one' },
  })
  assert.deepEqual(authenticate({ headers: { authorization: `Bearer ${key}` } }, 'ZENUX_DASHBOARD_KEYS_JSON'), {
    tenant: 'tenant-one', device: null,
  })
  assert.equal(authenticate({ headers: { authorization: `Bearer ${'x'.repeat(48)}` } }, 'ZENUX_DASHBOARD_KEYS_JSON'), null)
  assert.throws(() => authenticate({ headers: { authorization: `Bearer ${key}` } }, 'MISSING_KEYS'), ConfigurationError)
})

test('cloud event schema excludes local and credential-adjacent fields', () => {
  const raw = {
    id: 'a'.repeat(48),
    ts: new Date().toISOString(),
    event: 'INTERCEPTED',
    tool: 'Write',
    secretType: 'Anthropic API Key',
    token: `ZNXR_REF_${'b'.repeat(24)}`,
    secretLength: 51,
    field: 'content',
    surface: 'cli',
    host: 'API.ANTHROPIC.COM',
    preview: 'sk-a••••last',
    meta: 'private metadata',
    targetPath: '/private/.env',
    project: 'customer',
    session: 'session-id',
  }
  const event = sanitizeEvent(raw)
  assert.ok(event)
  assert.equal(event.host, 'api.anthropic.com')
  for (const forbidden of ['preview', 'meta', 'targetPath', 'project', 'session']) {
    assert.equal(Object.hasOwn(event, forbidden), false)
  }
  assert.equal(sanitizeEvent({ ...raw, token: 'ZNXR_0123456789abcdef01234567' }), null)
  assert.equal(sanitizeEvent({ ...raw, ts: new Date(Date.now() + 10 * 60_000).toISOString() }), null)
  assert.equal(sanitizeEvent({ ...raw, event: 'MADE_UP_INTRUSION' }), null)
  assert.equal(sanitizeEvent({ ...raw, event: 'RESOLVED', host: undefined }), null)
  assert.equal(sanitizeEvent({ ...raw, event: 'REFUSED_HOST_MISMATCH', token: undefined }), null)
})

test('device status accepts only explicit booleans and a bounded version', () => {
  assert.deepEqual(sanitizeStatus({ daemon: true, proxy: true, hooks: false, ca: true, vault: true, version: '1.2.3', extra: true }), {
    daemon: true, proxy: true, hooks: false, ca: true, vault: true, version: '1.2.3',
  })
  assert.equal(sanitizeStatus({ daemon: true, proxy: 'yes', hooks: false, ca: true, vault: true }), null)
  assert.equal(sanitizeStatus({ daemon: true }), null)
})

class MemoryRedis {
  constructor() { this.hashes = new Map(); this.sorted = new Map(); this.strings = new Map() }
  multi() {
    const commands = []
    const pipeline = {}
    for (const name of ['hsetnx', 'zadd', 'expire', 'hset', 'zrem', 'hdel', 'incr']) {
      pipeline[name] = (...args) => { commands.push(() => this[name](...args)); return pipeline }
    }
    pipeline.exec = async () => Promise.all(commands.map(command => command()))
    return pipeline
  }
  async hsetnx(key, field, value) {
    const hash = this.hashes.get(key) || new Map()
    this.hashes.set(key, hash)
    if (hash.has(field)) return 0
    hash.set(field, value)
    return 1
  }
  async hset(key, values) {
    const hash = this.hashes.get(key) || new Map()
    this.hashes.set(key, hash)
    for (const [field, value] of Object.entries(values)) hash.set(field, value)
    return Object.keys(values).length
  }
  async hmget(key, ...fields) {
    const hash = this.hashes.get(key) || new Map()
    return Object.fromEntries(fields.filter(field => hash.has(field)).map(field => [field, hash.get(field)]))
  }
  async hgetall(key) { return Object.fromEntries(this.hashes.get(key) || []) }
  async hdel(key, ...fields) {
    const hash = this.hashes.get(key) || new Map()
    return fields.reduce((count, field) => count + (hash.delete(field) ? 1 : 0), 0)
  }
  async zadd(key, options, row) {
    const sorted = this.sorted.get(key) || new Map()
    this.sorted.set(key, sorted)
    if (options?.nx && sorted.has(row.member)) return 0
    sorted.set(row.member, row.score)
    return 1
  }
  async zrange(key, start, stop, options = {}) {
    let rows = [...(this.sorted.get(key) || new Map())].sort((a, b) => a[1] - b[1]).map(([id]) => id)
    if (options.rev) rows.reverse()
    const end = stop < 0 ? rows.length + stop : stop
    if (end < start) return []
    return rows.slice(start, end + 1)
  }
  async zrem(key, ...members) {
    const sorted = this.sorted.get(key) || new Map()
    return members.reduce((count, member) => count + (sorted.delete(member) ? 1 : 0), 0)
  }
  async expire() { return 1 }
  async incr(key) {
    const value = (this.strings.get(key) || 0) + 1
    this.strings.set(key, value)
    return value
  }
}

test('event IDs are immutable replay keys and tenants have disjoint keyspaces', async () => {
  const redis = new MemoryRedis()
  const first = { id: 'a'.repeat(48), ts: '2026-08-14T10:00:00.000Z', event: 'INTERCEPTED' }
  const rewritten = { ...first, event: 'RESOLVED' }
  assert.equal(await writeEvents('tenant-one', 'device-1', [first], { daemon: true }, redis), 1)
  assert.equal(await writeEvents('tenant-one', 'device-1', [rewritten], { daemon: true }, redis), 0)
  assert.deepEqual(await readEvents('tenant-one', 10, redis), [first])
  assert.deepEqual(await readEvents('tenant-two', 10, redis), [])
  assert.notDeepEqual(keysForTenant('tenant-one'), keysForTenant('tenant-two'))
})

test('distributed rate bucket refuses above the limit and resets next window', async () => {
  const redis = new MemoryRedis()
  const now = Date.parse('2026-08-14T10:00:00Z')
  assert.equal((await takeRateLimit('login', 'abc123', 2, 60, redis, now)).allowed, true)
  assert.equal((await takeRateLimit('login', 'abc123', 2, 60, redis, now + 1)).allowed, true)
  const refused = await takeRateLimit('login', 'abc123', 2, 60, redis, now + 2)
  assert.equal(refused.allowed, false)
  assert.ok(refused.retryAfter >= 1 && refused.retryAfter <= 60)
  assert.equal((await takeRateLimit('login', 'abc123', 2, 60, redis, now + 60_000)).allowed, true)
})
