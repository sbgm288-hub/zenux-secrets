const MAX_BODY_BYTES = 128 * 1024

export function json(res, status, body) {
  res.setHeader('cache-control', 'no-store')
  res.setHeader('content-type', 'application/json; charset=utf-8')
  res.setHeader('x-content-type-options', 'nosniff')
  res.setHeader('referrer-policy', 'no-referrer')
  return res.status(status).json(body)
}

export function requireSameOrigin(req, res, options = {}) {
  const origin = req.headers.origin
  if (!origin) {
    if (!options.requireOrigin) return true // daemon/CLI ingestion does not send a browser Origin header
    json(res, 403, { error: 'origin_header_required' })
    return false
  }
  const forwardedHost = String(req.headers['x-forwarded-host'] || req.headers.host || '')
  const forwardedProto = String(req.headers['x-forwarded-proto'] || 'https')
  try {
    if (new URL(origin).origin === `${forwardedProto}://${forwardedHost}`) return true
  } catch {}
  json(res, 403, { error: 'cross_origin_request_refused' })
  return false
}

export function bodyWithinLimit(req, res) {
  const length = Number(req.headers['content-length'] || 0)
  if (!Number.isFinite(length) || length > MAX_BODY_BYTES) {
    json(res, 413, { error: 'request_too_large', maxBytes: MAX_BODY_BYTES })
    return false
  }
  // Vercel normally provides a parsed body. Checking it closes the chunked/missing-length
  // path where treating an absent Content-Length as zero made the advertised limit cosmetic.
  try {
    const parsedLength = req.body == null ? 0 : Buffer.byteLength(JSON.stringify(req.body), 'utf8')
    if (parsedLength <= MAX_BODY_BYTES) return true
  } catch {}
  json(res, 413, { error: 'request_too_large', maxBytes: MAX_BODY_BYTES })
  return false
}

export function method(req, res, allowed) {
  if (allowed.includes(req.method)) return true
  res.setHeader('allow', allowed.join(', '))
  json(res, 405, { error: 'method_not_allowed' })
  return false
}
