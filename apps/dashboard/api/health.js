import { json, method } from './_lib/http.js'

export default function handler(req, res) {
  if (!method(req, res, ['GET'])) return
  return json(res, 200, {
    service: 'zenux-cloud-dashboard',
    realDataOnly: true,
    storageConfigured: Boolean(process.env.UPSTASH_REDIS_REST_URL && process.env.UPSTASH_REDIS_REST_TOKEN),
    ingestAuthConfigured: Boolean(process.env.ZENUX_INGEST_KEYS_JSON),
    dashboardAuthConfigured: Boolean(process.env.ZENUX_DASHBOARD_KEYS_JSON),
    sessionSigningConfigured: Buffer.byteLength(process.env.ZENUX_SESSION_SIGNING_KEY || '', 'utf8') >= 32,
  })
}
