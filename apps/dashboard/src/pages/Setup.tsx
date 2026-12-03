import { useEffect, useState } from 'react'
import type { SystemStatus } from '../types'
import { C } from '../theme'

// Both transports are same-origin: local HTTP reaches the daemon; hosted HTTPS reaches the
// authenticated cloud API. Cloud pairing remains deployment-managed until device onboarding
// and OS-keyring storage are complete.
import { apiFetch, IS_CLOUD } from '../daemon'

// ── Cross-OS connect commands ────────────────────────────────────────────────
// The real launcher is `npx ts-node znxr-launch.ts` (cross-platform via npx). On
// Windows the `.ps1` files are convenience wrappers; macOS/Linux use the `.sh`
// siblings. Per-shell differences that matter: how you set an inline env var, and
// how the OS trusts the local CA.
type OSKey = 'windows' | 'macos' | 'linux'

const OS_LABEL: Record<OSKey, string> = { windows: 'Windows', macos: 'macOS', linux: 'Linux' }

function detectOS(): OSKey {
  if (typeof navigator === 'undefined') return 'windows'
  const ua = navigator.userAgent
  if (/Win/i.test(ua)) return 'windows'
  if (/Mac/i.test(ua)) return 'macos'
  return 'linux'
}

// The one install command wires the Claude Code hooks and starts the daemon.
// zenux-cli.sh is the canonical connector (install.sh is kept as an identical
// alias for older links). The installer is non-destructive and idempotent — it
// preserves any other hooks you already have and is safe to re-run.
const CMD = {
  cli: (os: OSKey) =>
    os === 'windows'
      ? 'irm https://zenux-secrets.vercel.app/install.ps1 | iex'
      : 'curl -fsSL https://zenux-secrets.vercel.app/zenux-cli.sh | bash',
  desktop: (os: OSKey) =>
    os === 'windows'
      ? 'irm https://zenux-secrets.vercel.app/install.ps1 | iex'
      : 'curl -fsSL https://zenux-secrets.vercel.app/zenux-cli.sh | bash',
  installCa: () => 'npx ts-node znxr-launch.ts --install-ca',
  e2e: (os: OSKey) =>
    os === 'windows'
      ? '$env:ANTHROPIC_API_KEY="<your-key>"; npx ts-node znxr-launch.ts -- npx ts-node znxr-e2e-test.ts'
      : 'ANTHROPIC_API_KEY="<your-key>" npx ts-node znxr-launch.ts -- npx ts-node znxr-e2e-test.ts',
}

const CA_DETAIL: Record<OSKey, string> = {
  windows: 'Root CA trusted in the Windows cert store — required for HTTPS interception',
  macos: 'Root CA trusted in the macOS login keychain — required for HTTPS interception',
  linux: 'Root CA trusted via the system trust store (update-ca-certificates) — required for HTTPS interception',
}

function Check({ label, ok, detail }: { label: string; ok: boolean; detail?: string }) {
  return (
    <div style={{
      display: 'flex', alignItems: 'center', gap: 14,
      padding: '14px 18px', borderRadius: 10,
      background: C.surface, border: `1px solid ${C.border}`,
    }}>
      <div style={{
        width: 28, height: 28, borderRadius: 8, flexShrink: 0,
        background: ok ? `${C.green}14` : `${C.red}14`,
        border: `1px solid ${ok ? C.green : C.red}28`,
        display: 'flex', alignItems: 'center', justifyContent: 'center',
        fontSize: 11, fontWeight: 700, color: ok ? C.green : C.red, fontFamily: 'monospace',
      }}>
        {ok ? '✓' : '✗'}
      </div>
      <div style={{ flex: 1 }}>
        <div style={{ color: C.text, fontSize: 13, fontWeight: 500, fontFamily: 'system-ui', marginBottom: 2 }}>{label}</div>
        {detail && <div style={{ color: C.textSub, fontSize: 11, fontFamily: 'system-ui' }}>{detail}</div>}
      </div>
      <span style={{
        fontSize: 10, fontWeight: 600, letterSpacing: 0.5,
        color: ok ? C.green : C.red,
        background: ok ? `${C.green}14` : `${C.red}14`,
        padding: '2px 8px', borderRadius: 4,
        border: `1px solid ${ok ? C.green : C.red}28`,
        fontFamily: 'system-ui',
      }}>{ok ? 'OK' : 'NOT SET'}</span>
    </div>
  )
}

function CodeBlock({ children, big }: { children: string; big?: boolean }) {
  const [copied, setCopied] = useState(false)
  return (
    <div style={{ position: 'relative' }}>
      <pre style={{
        background: C.bg, border: `1px solid ${C.border}`, borderRadius: 9,
        padding: big ? '18px 20px' : '14px 16px', fontSize: big ? 13 : 11, fontFamily: 'monospace',
        color: big ? C.text : C.textSub, overflowX: 'auto', lineHeight: 1.7,
        whiteSpace: 'pre-wrap', wordBreak: 'break-all',
      }}>{children}</pre>
      <button
        onClick={() => { navigator.clipboard.writeText(children); setCopied(true); setTimeout(() => setCopied(false), 1500) }}
        style={{
          position: 'absolute', top: big ? 12 : 8, right: big ? 12 : 8,
          padding: '4px 12px', borderRadius: 6, border: `1px solid ${copied ? C.green : C.border}`,
          background: C.surfaceHigh, color: copied ? C.green : C.textSub,
          fontSize: 11, cursor: 'pointer', fontFamily: 'system-ui', fontWeight: 500,
        }}
      >{copied ? 'Copied' : 'Copy'}</button>
    </div>
  )
}

function ConnectCard({ title, sub, command, connected, connectedLabel, waitingLabel, note, loading }: {
  title: string; sub: string; command: string; connected: boolean;
  connectedLabel: string; waitingLabel: string; note?: string; loading: boolean;
}) {
  return (
    <div style={{
      background: C.surface, border: `1px solid ${connected ? `${C.green}30` : C.border}`,
      borderRadius: 14, padding: '22px 24px',
    }}>
      <div style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', marginBottom: 14 }}>
        <div style={{ fontSize: 15, fontWeight: 600, color: C.text, fontFamily: 'system-ui' }}>{title}</div>
        <div style={{ fontSize: 12, color: C.textSub, fontFamily: 'system-ui' }}>{sub}</div>
      </div>

      <CodeBlock big>{command}</CodeBlock>

      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 16 }}>
        {connected ? (
          <>
            <span style={{ width: 8, height: 8, borderRadius: '50%', background: C.green, boxShadow: `0 0 6px ${C.green}` }} />
            <span style={{ fontSize: 13, color: C.green, fontFamily: 'system-ui', fontWeight: 500 }}>{connectedLabel}</span>
          </>
        ) : (
          <>
            <span className="wait-dot" style={{ width: 8, height: 8, borderRadius: '50%', background: C.textSub }} />
            <span style={{ fontSize: 13, color: C.textSub, fontFamily: 'system-ui' }}>{loading ? 'Checking…' : waitingLabel}</span>
          </>
        )}
      </div>

      {note && (
        <div style={{ marginTop: 14, fontSize: 12, color: C.textSub, fontFamily: 'system-ui', lineHeight: 1.5 }}>{note}</div>
      )}
    </div>
  )
}

export function Setup() {
  const [status, setStatus] = useState<SystemStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [os, setOS] = useState<OSKey>('windows')

  useEffect(() => { setOS(detectOS()) }, [])

  useEffect(() => {
    const poll = () => apiFetch('/api/status')
      .then(r => r.ok ? r.json() : Promise.reject())
      .then(s => { setStatus(s); setLoading(false) })
      .catch(() => { setStatus(null); setLoading(false) })
    poll()
    const t = setInterval(poll, 1500)
    return () => clearInterval(t)
  }, [])

  const all = status ? [status.daemon, status.proxy, status.hooks, status.ca, status.vault].every(Boolean) : false
  const desktopLive = (status?.sessions ?? []).some(s => s.surface === 'desktop')

  return (
    <div style={{ flex: 1, overflowY: 'auto', background: C.bg }}>
      <style>{`
        @keyframes waitPulse { 0%,100%{ opacity:1; } 50%{ opacity:0.35; } }
        .wait-dot { animation: waitPulse 1.1s ease-in-out infinite; }
      `}</style>

      <div style={{ maxWidth: 700, margin: '0 auto', padding: '36px 40px 60px' }}>

        <div style={{ marginBottom: 24, display: 'flex', alignItems: 'flex-end', justifyContent: 'space-between', gap: 16, flexWrap: 'wrap' }}>
          <div>
            <h1 style={{ fontSize: 20, fontWeight: 600, color: C.text, fontFamily: 'system-ui', letterSpacing: -0.3, marginBottom: 5 }}>Connect Zenux</h1>
            <p style={{ color: C.textSub, fontSize: 13, fontFamily: 'system-ui', lineHeight: 1.5 }}>
              {IS_CLOUD
                ? 'Install Zenux on the device first. Cloud pairing is currently deployment-managed and the status below reports only authenticated device uploads.'
                : 'Pick your surface and run the one command. The local dashboard connects automatically.'}
            </p>
          </div>
          <div style={{ display: 'inline-flex', gap: 2, padding: 2, background: C.surface, border: `1px solid ${C.border}`, borderRadius: 9 }}>
            {(['windows', 'macos', 'linux'] as const).map(o => (
              <button
                key={o}
                onClick={() => setOS(o)}
                style={{
                  padding: '5px 13px', borderRadius: 7, border: 'none', cursor: 'pointer',
                  fontSize: 12, fontWeight: 600, fontFamily: 'system-ui',
                  background: os === o ? `${C.accent}22` : 'transparent',
                  color: os === o ? C.text : C.textSub,
                }}
              >{OS_LABEL[o]}</button>
            ))}
          </div>
        </div>

        {/* Connect cards: one per surface */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14, marginBottom: 32 }}>
          <ConnectCard
            title="Claude Code (CLI)"
            sub="Hooks — supported tool schemas"
            command={CMD.cli(os)}
            connected={Boolean(status?.hooks)}
            connectedLabel="Connected — configured hooks are active"
            waitingLabel="Not connected — run the command above"
            loading={loading}
          />
          <ConnectCard
            title="Claude Desktop"
            sub="MCP — protected tools"
            command={CMD.desktop(os)}
            connected={desktopLive}
            connectedLabel="Connected — a Desktop session is live"
            waitingLabel="Desktop coverage in progress — CLI is the supported surface today"
            note="Claude Desktop has no hook mechanism, so coverage comes from a Zenux MCP server plus the shared egress proxy. Both are still being wired up — the CLI (hooks) is the protected surface right now."
            loading={loading}
          />
        </div>

        {/* Detailed checklist */}
        <div style={{ marginBottom: 12 }}>
          <div style={{ fontSize: 11, fontWeight: 600, color: C.textSub, letterSpacing: 0.8, fontFamily: 'system-ui', marginBottom: 12, textTransform: 'uppercase' }}>
            Connection detail
          </div>
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginBottom: 28 }}>
          <Check label="Daemon"          ok={status?.daemon ?? false} detail={os === 'windows' ? 'Named-pipe server that handles hook calls' : 'Unix-socket server that handles hook calls'} />
          <Check label="HTTPS Proxy"     ok={status?.proxy ?? false}  detail="Local MITM proxy on port 14322 — resolves tokens at egress" />
          <Check label="Hooks"           ok={status?.hooks ?? false}  detail="PreToolUse / PostToolUse in ~/.claude/settings.local.json" />
          <Check label="CA Certificate"  ok={status?.ca ?? false}     detail={CA_DETAIL[os]} />
          <Check label="Vault"           ok={status?.vault ?? false}  detail="AES-256-GCM encrypted JSON store at ~/.zenux/vault.db" />
        </div>

        {all && (
          <div style={{
            padding: '12px 16px', borderRadius: 9, marginBottom: 28,
            background: `${C.green}0e`, border: `1px solid ${C.green}28`,
            color: C.green, fontSize: 13, fontFamily: 'system-ui',
          }}>
            All systems running. Your agent is protected.
          </div>
        )}

        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          {[
            {
              label: 'First-time: trust the local CA (run once)',
              code: CMD.installCa(),
            },
            {
              label: 'End-to-end test',
              code: CMD.e2e(os),
            },
          ].map(({ label, code }) => (
            <div key={label}>
              <div style={{ fontSize: 11, fontWeight: 600, color: C.textSub, letterSpacing: 0.8, fontFamily: 'system-ui', marginBottom: 8, textTransform: 'uppercase' }}>{label}</div>
              <CodeBlock>{code}</CodeBlock>
            </div>
          ))}
        </div>

        <div style={{ borderTop: `1px solid ${C.border}`, paddingTop: 28, marginTop: 28 }}>
          <div style={{ fontSize: 11, fontWeight: 600, color: C.textSub, letterSpacing: 0.8, fontFamily: 'system-ui', marginBottom: 16, textTransform: 'uppercase' }}>How it works</div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {[
              ['Hook intercepts', 'Configured hooks inspect supported tool fields. Recognized secrets are swapped for ZNXR_ tokens before the tool executes.'],
              ['Token issued', 'The real value is AES-256-GCM encrypted in the local vault. Same key always maps to the same token.'],
              ['Proxy resolves', 'At network egress, tokens are replaced with real credentials — but only to their bound provider host.'],
              ['Covered action uses a token', 'Supported tool inputs are rewritten before execution and supported model-facing outputs are tokenized afterwards. Pre-hook transcripts, detector gaps, and bypass paths remain documented limits.'],
            ].map(([title, body]) => (
              <div key={title} style={{
                display: 'flex', gap: 14, padding: '12px 14px', borderRadius: 9,
                background: C.surface, border: `1px solid ${C.border}`,
              }}>
                <div style={{
                  width: 5, borderRadius: 4, flexShrink: 0,
                  background: `${C.accent}40`, alignSelf: 'stretch',
                }} />
                <div>
                  <div style={{ color: C.text, fontSize: 12, fontWeight: 600, fontFamily: 'system-ui', marginBottom: 3 }}>{title}</div>
                  <div style={{ color: C.textSub, fontSize: 12, fontFamily: 'system-ui', lineHeight: 1.6 }}>{body}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
