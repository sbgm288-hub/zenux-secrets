import { authenticate, ConfigurationError } from './_lib/auth.js'
import { sanitizeEvent, sanitizeStatus } from './_lib/events.js'
import { takeRateLimit, writeEvents } from './_lib/store.js'
import { bodyWithinLimit, json, method, requireSameOrigin } from './_lib/http.js'

export default async function handler(req, res) {
  if (!method(req, res, ['POST']) || !bodyWithinLimit(req, res) || !requireSameOrigin(req, res)) return
  try {
    const identity = authenticate(req, 'ZENUX_INGEST_KEYS_JSON')
    if (!identity?.device) return json(res, 401, { error: 'invalid_ingest_credential' })
    const rate = await takeRateLimit('ingest', `${identity.tenant}:${identity.device}`, 120, 60)
    if (!rate.allowed) {
      res.setHeader('retry-after', String(rate.retryAfter))
      return json(res, 429, { error: 'ingest_rate_limited' })
    }
    const input = req.body
    if (!input || !Array.isArray(input.events) || input.events.length > 100) {
      return json(res, 400, { error: 'events_must_contain_0_to_100_items' })
    }
    const events = input.events.map(sanitizeEvent)
    if (events.some(event => !event)) return json(res, 400, { error: 'event_schema_rejected' })
    const status = sanitizeStatus(input.status)
    if (!status) return json(res, 400, { error: 'complete_status_snapshot_required' })
    const accepted = await writeEvents(identity.tenant, identity.device, events, status)
    return json(res, 202, { accepted, duplicates: events.length - accepted })
  } catch (error) {
    if (error instanceof ConfigurationError) return json(res, 503, { error: 'cloud_not_configured' })
    console.error('ingest failed:', error?.message || error)
    return json(res, 500, { error: 'ingest_failed' })
  }
}
