import { authenticateDashboardSession, ConfigurationError } from './_lib/auth.js'
import { readEvents } from './_lib/store.js'
import { json, method, requireSameOrigin } from './_lib/http.js'

export default async function handler(req, res) {
  if (!method(req, res, ['GET']) || !requireSameOrigin(req, res)) return
  try {
    const identity = authenticateDashboardSession(req)
    if (!identity) return json(res, 401, { error: 'invalid_dashboard_credential' })
    const limit = Math.max(1, Math.min(1000, Number(req.query.limit) || 300))
    return json(res, 200, await readEvents(identity.tenant, limit))
  } catch (error) {
    if (error instanceof ConfigurationError) return json(res, 503, { error: 'cloud_not_configured' })
    console.error('audit read failed:', error?.message || error)
    return json(res, 500, { error: 'audit_read_failed' })
  }
}
