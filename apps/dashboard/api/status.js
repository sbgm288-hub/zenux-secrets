import { authenticateDashboardSession, ConfigurationError } from './_lib/auth.js'
import { readStatuses } from './_lib/store.js'
import { json, method, requireSameOrigin } from './_lib/http.js'

export default async function handler(req, res) {
  if (!method(req, res, ['GET']) || !requireSameOrigin(req, res)) return
  try {
    const identity = authenticateDashboardSession(req)
    if (!identity) return json(res, 401, { error: 'invalid_dashboard_credential' })
    const devices = await readStatuses(identity.tenant)
    const active = devices.filter(device => Date.now() - Date.parse(device.lastSeenAt) < 30_000)
    return json(res, 200, {
      cloud: true,
      connected: active.length > 0,
      devices,
      // Aggregate only explicit boolean reports. Missing is false/unknown, never fabricated.
      daemon: active.some(device => device.daemon === true),
      proxy: active.some(device => device.proxy === true),
      hooks: active.some(device => device.hooks === true),
      ca: active.some(device => device.ca === true),
      vault: active.some(device => device.vault === true),
    })
  } catch (error) {
    if (error instanceof ConfigurationError) return json(res, 503, { error: 'cloud_not_configured' })
    console.error('status read failed:', error?.message || error)
    return json(res, 500, { error: 'status_read_failed' })
  }
}
