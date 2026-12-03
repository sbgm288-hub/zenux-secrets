import {
  authenticateDashboardSession,
  clientFingerprint,
  clearSessionCookie,
  ConfigurationError,
  createDashboardSession,
  sessionCookie,
} from './_lib/auth.js'
import { bodyWithinLimit, json, method, requireSameOrigin } from './_lib/http.js'
import { takeRateLimit } from './_lib/store.js'

export default async function handler(req, res) {
  if (!method(req, res, ['GET', 'POST', 'DELETE'])) return
  try {
    if (req.method === 'GET') {
      const identity = authenticateDashboardSession(req)
      if (!identity) return json(res, 401, { authenticated: false })
      return json(res, 200, { authenticated: true })
    }

    // Session mutation is browser-only. Unlike ingestion, an absent Origin is not accepted:
    // this prevents login CSRF/session swapping with an attacker's own dashboard credential.
    if (!requireSameOrigin(req, res, { requireOrigin: true })) return
    if (req.method === 'DELETE') {
      res.setHeader('set-cookie', clearSessionCookie())
      return json(res, 200, { authenticated: false })
    }
    if (!bodyWithinLimit(req, res)) return
    if (!String(req.headers['content-type'] || '').toLowerCase().startsWith('application/json')) {
      return json(res, 415, { error: 'application_json_required' })
    }
    const rate = await takeRateLimit('login', clientFingerprint(req), 30, 10 * 60)
    if (!rate.allowed) {
      res.setHeader('retry-after', String(rate.retryAfter))
      return json(res, 429, { error: 'login_rate_limited' })
    }
    const token = createDashboardSession(req.body?.key)
    if (!token) return json(res, 401, { error: 'invalid_dashboard_credential' })
    res.setHeader('set-cookie', sessionCookie(token))
    return json(res, 200, { authenticated: true })
  } catch (error) {
    if (error instanceof ConfigurationError) return json(res, 503, { error: 'cloud_not_configured' })
    console.error('dashboard session failed:', error?.message || error)
    return json(res, 500, { error: 'session_failed' })
  }
}
