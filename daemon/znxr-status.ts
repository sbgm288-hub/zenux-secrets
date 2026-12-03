// `zenux status` — answers exactly one question: am I protected right now? (#409)
//
// This is a LIVENESS read, not a proof. It asks the running daemon what it can see; it does
// not mint a canary or push anything through the real hook. `zenux verify` is the proof, and
// the two share a vocabulary on purpose.
//
// The first line is the whole answer and is meant to be readable in one second, because it is
// the first thing anyone sees — in a terminal, in a screenshot, or in a screen recording. The
// detail lives behind `--verbose`, and the machine-readable form behind `--json`. Piling the
// diagnostics into the default output is how a status command stops being read at all.
//
// Exit code carries the same answer for scripts: 0 protected, 1 degraded, 2 not protected.

import { classify, fetchStatus, wiredClients, PORT, DaemonStatus } from './lib/status-probe'
export { classify, fetchStatus, wiredClients } from './lib/status-probe'
export type { StatusState, DaemonStatus, Classification } from './lib/status-probe'

function summary(status: DaemonStatus): string {
  const clients = wiredClients(status)
  const parts = [
    clients.length ? clients.join(' + ') : 'no client wired',
    `egress proxy ${status.proxy ? 'up' : 'down'}`,
    `vault ${status.vault ? 'sealed' : 'unreadable'}`,
  ]
  if (status.version) parts.push(`v${status.version}`)
  return parts.join(' · ')
}

export async function main(): Promise<void> {
  const status = await fetchStatus()

  if (process.argv.includes('--json')) {
    const { state, reason } = classify(status)
    console.log(JSON.stringify({ state, reason, status }))
    process.exit(state === 'PROTECTED' ? 0 : state === 'DEGRADED' ? 1 : 2)
  }

  const { state, reason } = classify(status)
  console.log(`ZENUX STATUS: ${state}`)
  if (reason) console.log(`  ${reason}`)
  if (status) console.log(`  ${summary(status)}`)

  if (process.argv.includes('--verbose') || process.argv.includes('-v')) {
    if (!status) {
      console.log(`  nothing to detail — 127.0.0.1:${PORT} did not answer`)
    } else {
      // Stated as a fact with its consequence, not as a check mark. A customer reading this
      // should be able to tell what breaks, not just which boolean is false.
      console.log(`  system CA trusted   : ${status.ca ? 'yes' : 'no (optional — the hook scopes proxy+CA env onto the agent’s own commands)'}`)
      const gate = status.gate || {}
      console.log(`  gate integrity      : ${gate.applicable === false ? 'n/a (running from source, not an installed bundle)' : gate.ok ? 'matches the installed manifest' : gate.reason || 'does not match'}`)
      const broken = status.tokenizedFiles || []
      console.log(`  files holding tokens: ${broken.length === 0 ? 'none' : `${broken.length} (\`zenux restore --all\` puts the real values back)`}`)
      for (const f of broken.slice(0, 5)) console.log(`      ${f}`)
    }
  }

  console.log('  This is a liveness check, not a proof. Run `zenux verify` to prove interception on this machine.')
  process.exit(state === 'PROTECTED' ? 0 : state === 'DEGRADED' ? 1 : 2)
}

if (require.main === module) main().catch(() => {
  // The status check itself failing is not evidence of protection, so it must not read as it.
  console.log('ZENUX STATUS: NOT PROTECTED')
  console.log('  the status check itself failed — run `zenux verify`')
  process.exit(2)
})
