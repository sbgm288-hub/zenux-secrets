import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

export class ConfigurationError extends Error {}

export const SESSION_COOKIE = '__Host-zenux_session'
export const SESSION_MAX_AGE_SECONDS = 8 * 60 * 60

function bearerCredential(req) {
  const header = String(req.headers.authorization || '')
  const match = header.match(/^Bearer\s+([^\s]+)$/i)
  return match?.[1] || null
}

export function credentialHash(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function keyMap(name) {
  const raw = process.env[name]
  if (!raw) throw new ConfigurationError(`${name} is not configured`)
  let value
  try { value = JSON.parse(raw) } catch { throw new ConfigurationError(`${name} is not valid JSON`) }
  if (!value || Array.isArray(value) || typeof value !== 'object') {
    throw new ConfigurationError(`${name} must be a JSON object keyed by SHA-256 credential hash`)
  }
  return value
}

function identityForHash(hash, mapName) {
  const record = keyMap(mapName)[hash]
  if (!record || typeof record.tenant !== 'string') return null
  if (!/^[a-z0-9][a-z0-9_-]{1,62}$/i.test(record.tenant)) return null
  return {
    tenant: record.tenant,
    device: typeof record.device === 'string' && /^[a-z0-9][a-z0-9_.-]{1,62}$/i.test(record.device)
      ? record.device
      : null,
  }
}

export function authenticateCredential(token, mapName) {
  if (typeof token !== 'string' || token.length < 32 || token.length > 256) return null
  return identityForHash(credentialHash(token), mapName)
}

// Device ingestion remains a bearer-token protocol. Dashboard reads deliberately do not:
// the browser exchanges its long-lived key once for an HttpOnly, host-only session cookie.
export function authenticate(req, mapName) {
  return authenticateCredential(bearerCredential(req), mapName)
}

function signingKey() {
  const value = process.env.ZENUX_SESSION_SIGNING_KEY
  if (!value || Buffer.byteLength(value, 'utf8') < 32) {
    throw new ConfigurationError('ZENUX_SESSION_SIGNING_KEY must contain at least 32 bytes')
  }
  return value
}

export function clientFingerprint(req) {
  // Vercel documents x-vercel-forwarded-for as its canonical client address header and uses
  // it when an upstream proxy may overwrite x-forwarded-for. Store only a keyed digest, never
  // a raw IP address, in the Redis rate-limit bucket.
  const address = String(
    req.headers['x-vercel-forwarded-for'] || req.headers['x-forwarded-for'] ||
    req.socket?.remoteAddress || 'unknown',
  ).split(',')[0].trim().slice(0, 128)
  return createHmac('sha256', signingKey()).update(`rate-limit\0${address}`, 'utf8').digest('hex').slice(0, 32)
}

function sign(encodedPayload) {
  return createHmac('sha256', signingKey()).update(`v1.${encodedPayload}`, 'utf8').digest('base64url')
}

function cookieValue(req) {
  const raw = String(req.headers.cookie || '')
  for (const part of raw.split(';')) {
    const index = part.indexOf('=')
    if (index < 0) continue
    if (part.slice(0, index).trim() === SESSION_COOKIE) return part.slice(index + 1).trim()
  }
  return null
}

export function createDashboardSession(credential, now = Date.now()) {
  const identity = authenticateCredential(credential, 'ZENUX_DASHBOARD_KEYS_JSON')
  if (!identity) return null
  const hash = credentialHash(credential)
  const issuedAt = Math.floor(now / 1000)
  const payload = Buffer.from(JSON.stringify({
    v: 1,
    tenant: identity.tenant,
    kid: hash,
    iat: issuedAt,
    exp: issuedAt + SESSION_MAX_AGE_SECONDS,
  }), 'utf8').toString('base64url')
  return `v1.${payload}.${sign(payload)}`
}

export function authenticateDashboardSession(req, now = Date.now()) {
  const token = cookieValue(req)
  if (!token || token.length > 2048) return null
  const parts = token.split('.')
  if (parts.length !== 3 || parts[0] !== 'v1') return null
  let supplied
  let expected
  let payload
  try {
    supplied = Buffer.from(parts[2], 'base64url')
    expected = Buffer.from(sign(parts[1]), 'base64url')
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return null
    payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
  } catch {
    return null
  }
  const current = Math.floor(now / 1000)
  if (payload?.v !== 1 || !Number.isInteger(payload.iat) || !Number.isInteger(payload.exp)) return null
  if (payload.iat > current + 60 || payload.exp <= current || payload.exp - payload.iat !== SESSION_MAX_AGE_SECONDS) return null
  if (typeof payload.kid !== 'string' || !/^[a-f0-9]{64}$/.test(payload.kid)) return null
  const identity = identityForHash(payload.kid, 'ZENUX_DASHBOARD_KEYS_JSON')
  if (!identity || identity.tenant !== payload.tenant) return null
  return identity
}

export function sessionCookie(token) {
  return `${SESSION_COOKIE}=${token}; Path=/; Max-Age=${SESSION_MAX_AGE_SECONDS}; HttpOnly; Secure; SameSite=Strict`
}

export function clearSessionCookie() {
  return `${SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict`
}
