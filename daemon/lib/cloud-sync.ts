// Optional outbound cloud event transport. Disabled unless all three ZENUX_CLOUD_*
// variables are present. It sends a strict metadata projection: no plaintext, masked preview,
// raw ZNXR token, meta, file path, project, session, or local audit identifier.

import { createHmac } from 'crypto'
import type { ZnxrEvent } from './audit'

export interface CloudStatusSnapshot {
  daemon: boolean
  proxy: boolean
  hooks: boolean
  ca: boolean
  vault: boolean
  version?: string
}

export interface CloudSyncState {
  enabled: boolean
  connected: boolean
  lastSuccessAt: string | null
  lastError: string | null
  pending: number
}

type FetchLike = (input: string, init: RequestInit) => Promise<Response>

function safeText(value: unknown, max: number): string | undefined {
  if (typeof value !== 'string') return undefined
  const clean = value.replace(/[\u0000-\u001f\u007f]/g, '').trim()
  return clean ? clean.slice(0, max) : undefined
}

export class CloudSync {
  readonly state: CloudSyncState = {
    enabled: true,
    connected: false,
    lastSuccessAt: null,
    lastError: null,
    pending: 0,
  }

  constructor(
    private readonly endpoint: string,
    private readonly token: string,
    private readonly device: string,
    private readonly fetcher: FetchLike,
  ) {}

  private digest(label: string, value: string, length = 48): string {
    return createHmac('sha256', this.token).update(`${label}\0${value}`, 'utf8').digest('hex').slice(0, length)
  }

  private project(event: ZnxrEvent): Record<string, unknown> {
    const token = event.token ? `ZNXR_REF_${this.digest('token', event.token, 24)}` : undefined
    const secretLength = Number(event.secretLength)
    return {
      id: this.digest('event', event.id),
      ts: event.ts,
      event: event.event,
      ...(safeText(event.tool, 64) ? { tool: safeText(event.tool, 64) } : {}),
      ...(safeText(event.secretType, 80) ? { secretType: safeText(event.secretType, 80) } : {}),
      ...(token ? { token } : {}),
      ...(safeText(event.field, 64) ? { field: safeText(event.field, 64) } : {}),
      ...(safeText(event.surface, 32) ? { surface: safeText(event.surface, 32) } : {}),
      ...(safeText(event.host, 253) ? { host: safeText(event.host, 253)?.toLowerCase() } : {}),
      ...(Number.isInteger(secretLength) && secretLength > 0 && secretLength <= 65536 ? { secretLength } : {}),
    }
  }

  async push(events: ZnxrEvent[], status: CloudStatusSnapshot): Promise<boolean> {
    const batch = events.slice(0, 100).map(event => this.project(event))
    this.state.pending = events.length
    const controller = new AbortController()
    const timeout = setTimeout(() => controller.abort(), 5000)
    try {
      const response = await this.fetcher(this.endpoint, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.token}`,
          'content-type': 'application/json',
          'user-agent': 'zenux-daemon-cloud-sync/1',
        },
        body: JSON.stringify({ device: this.device, events: batch, status }),
        signal: controller.signal,
      })
      if (!response.ok) throw new Error(`cloud returned HTTP ${response.status}`)
      this.state.connected = true
      this.state.lastSuccessAt = new Date().toISOString()
      this.state.lastError = null
      this.state.pending = Math.max(0, events.length - batch.length)
      return true
    } catch (error) {
      this.state.connected = false
      this.state.lastError = (error as Error)?.name === 'AbortError'
        ? 'cloud request timed out'
        : safeText((error as Error)?.message, 160) || 'cloud request failed'
      return false
    } finally {
      clearTimeout(timeout)
    }
  }
}

export function cloudSyncFromEnv(env = process.env, fetcher: FetchLike = fetch): CloudSync | null {
  const url = env.ZENUX_CLOUD_URL
  const token = env.ZENUX_CLOUD_TOKEN
  const device = env.ZENUX_CLOUD_DEVICE
  if (!url && !token && !device) return null
  if (!url || !token || !device) throw new Error('ZENUX_CLOUD_URL, ZENUX_CLOUD_TOKEN, and ZENUX_CLOUD_DEVICE must be set together')
  if (token.length < 32 || token.length > 256) throw new Error('ZENUX_CLOUD_TOKEN must contain 32 to 256 characters')
  if (!/^[a-z0-9][a-z0-9_.-]{1,62}$/i.test(device)) throw new Error('ZENUX_CLOUD_DEVICE is invalid')
  const endpoint = new URL('/api/ingest', url)
  const insecureLoopbackTest = env.ZENUX_CLOUD_ALLOW_INSECURE_TEST === '1' && ['127.0.0.1', 'localhost'].includes(endpoint.hostname)
  if (endpoint.protocol !== 'https:' && !insecureLoopbackTest) throw new Error('ZENUX_CLOUD_URL must use HTTPS')
  endpoint.username = ''
  endpoint.password = ''
  endpoint.search = ''
  endpoint.hash = ''
  return new CloudSync(endpoint.toString(), token, device, fetcher)
}
