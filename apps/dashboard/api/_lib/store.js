import { Redis } from '@upstash/redis'
import { ConfigurationError } from './auth.js'

const MAX_EVENTS = 5000
const RETENTION_SECONDS = 30 * 86400

let instance
export function store() {
  const url = process.env.UPSTASH_REDIS_REST_URL
  const token = process.env.UPSTASH_REDIS_REST_TOKEN
  if (!url || !token) throw new ConfigurationError('Upstash Redis is not configured')
  if (!instance) instance = new Redis({ url, token })
  return instance
}

// v2 stores immutable event IDs in the sorted set and payloads in a hash. v1 used the whole
// JSON payload as the sorted-set member, so the same ID with altered fields was a new member
// and bypassed replay deduplication. Tenant is accepted only from authenticated identity.
export const keysForTenant = tenant => ({
  eventOrder: `zenux:v2:${tenant}:event-order`,
  eventData: `zenux:v2:${tenant}:event-data`,
  statuses: `zenux:v2:${tenant}:devices`,
})

export async function takeRateLimit(scope, identity, limit, windowSeconds, redis = store(), now = Date.now()) {
  if (!/^[a-z0-9_-]{1,32}$/.test(scope) || !/^[a-z0-9:_.-]{1,160}$/i.test(identity)) {
    throw new Error('invalid rate-limit key')
  }
  const bucket = Math.floor(now / (windowSeconds * 1000))
  const key = `zenux:v2:rate:${scope}:${identity}:${bucket}`
  const transaction = redis.multi()
  transaction.incr(key)
  transaction.expire(key, windowSeconds + 5)
  const [count] = await transaction.exec()
  const retryAfter = Math.max(1, windowSeconds - Math.floor((now / 1000) % windowSeconds))
  return { allowed: Number(count) <= limit, remaining: Math.max(0, limit - Number(count)), retryAfter }
}

export async function writeEvents(tenant, device, events, status, redis = store()) {
  const keys = keysForTenant(tenant)
  const transaction = redis.multi()
  const insertResultIndexes = []
  for (const event of events) {
    // HSETNX makes the first authenticated report for an event ID immutable. ZADD NX orders
    // by that report's timestamp and also repairs an order entry if one was ever lost.
    insertResultIndexes.push(insertResultIndexes.length * 2)
    transaction.hsetnx(keys.eventData, event.id, JSON.stringify(event))
    transaction.zadd(keys.eventOrder, { nx: true }, { score: Date.parse(event.ts), member: event.id })
  }
  transaction.expire(keys.eventOrder, RETENTION_SECONDS)
  transaction.expire(keys.eventData, RETENTION_SECONDS)
  transaction.hset(keys.statuses, {
    [device]: JSON.stringify({ ...status, device, lastSeenAt: new Date().toISOString() }),
  })
  transaction.expire(keys.statuses, RETENTION_SECONDS)
  const results = await transaction.exec()

  // Retain the newest MAX_EVENTS. Cleanup follows the atomic insertion transaction; a
  // concurrent cleanup can remove the same old ID twice safely.
  const overflow = await redis.zrange(keys.eventOrder, 0, -(MAX_EVENTS + 1))
  if (overflow.length) {
    const cleanup = redis.multi()
    cleanup.zrem(keys.eventOrder, ...overflow)
    cleanup.hdel(keys.eventData, ...overflow)
    await cleanup.exec()
  }
  return insertResultIndexes.reduce((count, index) => count + (Number(results[index]) === 1 ? 1 : 0), 0)
}

export async function readEvents(tenant, limit, redis = store()) {
  const keys = keysForTenant(tenant)
  const ids = await redis.zrange(keys.eventOrder, 0, limit - 1, { rev: true })
  if (!ids.length) return []
  const values = await redis.hmget(keys.eventData, ...ids) || {}
  return ids.map(id => values[id]).map(row => {
    if (typeof row === 'string') {
      try { return JSON.parse(row) } catch { return null }
    }
    return row
  }).filter(Boolean)
}

export async function readStatuses(tenant, redis = store()) {
  const values = await redis.hgetall(keysForTenant(tenant).statuses) || {}
  return Object.values(values).map(value => {
    if (typeof value === 'string') {
      try { return JSON.parse(value) } catch { return null }
    }
    return value
  }).filter(Boolean)
}
