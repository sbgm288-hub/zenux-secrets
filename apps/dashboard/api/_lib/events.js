const MAX_TEXT = 160
const ID_RE = /^[a-f0-9]{24,64}$/
const TOKEN_REF_RE = /^ZNXR_REF_[a-f0-9]{24}$/
// Fail closed on the daemon's actual audit vocabulary. Accepting arbitrary uppercase labels
// let a holder of an ingest credential manufacture authoritative-looking product states.
// A new daemon event must be deliberately added here before the cloud presents it.
const EVENTS = new Set([
  'HOOK_ERROR', 'INTERCEPTED', 'OUTPUT_INTERCEPTED', 'PROMPT_INTERCEPTED',
  'REFUSED_HOST_MISMATCH', 'RESOLVED', 'ROTATED', 'ROTATE_REFUSED', 'TOFU_BIND',
  'VAULT_TAMPERED',
])

function text(value, max = MAX_TEXT) {
  if (typeof value !== 'string') return undefined
  const clean = value.replace(/[\u0000-\u001f\u007f]/g, '').trim()
  return clean ? clean.slice(0, max) : undefined
}

export function sanitizeEvent(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null
  const id = text(input.id, 64)
  const event = text(input.event, 64)
  const parsedTs = Date.parse(input.ts)
  const now = Date.now()
  if (!id || !ID_RE.test(id) || !event || !EVENTS.has(event)) return null
  if (!Number.isFinite(parsedTs) || parsedTs < now - 31 * 86400_000 || parsedTs > now + 5 * 60_000) return null

  const token = text(input.token, 40)
  if (token && !TOKEN_REF_RE.test(token)) return null
  const secretLength = Number(input.secretLength)

  // Deliberately omit meta, preview, targetPath, project, and session. Those fields can
  // contain secret fragments or customer-identifying data and remain local-only.
  const sanitized = {
    id,
    ts: new Date(parsedTs).toISOString(),
    event,
    ...(text(input.tool, 64) ? { tool: text(input.tool, 64) } : {}),
    ...(text(input.secretType, 80) ? { secretType: text(input.secretType, 80) } : {}),
    ...(token ? { token } : {}),
    ...(text(input.field, 64) ? { field: text(input.field, 64) } : {}),
    ...(text(input.surface, 32) ? { surface: text(input.surface, 32) } : {}),
    ...(text(input.host, 253) ? { host: text(input.host, 253).toLowerCase() } : {}),
    ...(Number.isInteger(secretLength) && secretLength > 0 && secretLength <= 65536 ? { secretLength } : {}),
  }
  // Keep the visual claim tied to actual evidence, not merely an event label. In particular,
  // the dashboard must never render "sent" or "blocked" without a device-reported token and
  // destination. The token is an HMAC-derived reference, never the local bearer token.
  if (['INTERCEPTED', 'OUTPUT_INTERCEPTED', 'PROMPT_INTERCEPTED'].includes(event) &&
      (!sanitized.token || !sanitized.secretType)) return null
  if (['RESOLVED', 'REFUSED_HOST_MISMATCH', 'TOFU_BIND'].includes(event) &&
      (!sanitized.token || !sanitized.host)) return null
  if (['ROTATED', 'VAULT_TAMPERED'].includes(event) && !sanitized.token) return null
  return sanitized
}

export function sanitizeStatus(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null
  const names = ['daemon', 'proxy', 'hooks', 'ca', 'vault']
  if (names.some(name => typeof input[name] !== 'boolean')) return null
  return {
    ...Object.fromEntries(names.map(name => [name, input[name]])),
    ...(text(input.version, 32) ? { version: text(input.version, 32) } : {}),
  }
}
