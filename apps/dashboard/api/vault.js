import { authenticateDashboardSession, ConfigurationError } from './_lib/auth.js'
import { readEvents } from './_lib/store.js'
import { json, method, requireSameOrigin } from './_lib/http.js'

export default async function handler(req, res) {
  if (!method(req, res, ['GET']) || !requireSameOrigin(req, res)) return
  try {
    const identity = authenticateDashboardSession(req)
    if (!identity) return json(res, 401, { error: 'invalid_dashboard_credential' })
    const events = await readEvents(identity.tenant, 1000)
    const tokens = new Map()
    for (const event of [...events].reverse()) {
      if (!event.token) continue
      const row = tokens.get(event.token) || {
        token: event.token,
        type: event.secretType || 'Secret',
        allowedHost: null,
        created: event.ts,
        lastUsed: null,
        useCount: 0,
      }
      if (event.host) row.allowedHost = event.host
      if (event.event === 'RESOLVED') {
        row.useCount++
        row.lastUsed = event.ts
      }
      tokens.set(event.token, row)
    }
    return json(res, 200, [...tokens.values()])
  } catch (error) {
    if (error instanceof ConfigurationError) return json(res, 503, { error: 'cloud_not_configured' })
    console.error('vault metadata read failed:', error?.message || error)
    return json(res, 500, { error: 'vault_read_failed' })
  }
}
