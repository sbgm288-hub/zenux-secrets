// `zenux rotate <token>` — point an existing ZNXR_ token at a new credential (#211).
//
// This is a real feature with a real use: you rotated the key at the provider and want every
// ZNXR_ already written into your files to keep working. It is also the single most dangerous
// operation the product has, because it is a SILENT substitution — the token in the user's
// .env does not change, the dashboard still shows a healthy entry, and every future request
// the proxy resolves authenticates with whatever value was supplied.
//
// It used to be a bare unauthenticated POST to /api/vault/rotate, which the agent could make.
// Both guards on that route (peer-UID, Host/Origin) exist to stop a DIFFERENT local user and a
// website the user visits; neither was ever designed to stop the agent, and the agent is the
// threat model. One curl and the credential behind any token was replaced, unaudited, with no
// way back to the original.
//
// WHY A CLI AND NOT A BROWSER FIELD. Over loopback HTTP there is no boundary between the agent
// and the user: same machine, same uid, same headers. Any nonce the daemon would hand a
// browser, it would hand the agent too. The one thing an agent driving Claude Code's Bash tool
// does not have is a TTY — so that is the gate, and it is enforced here, where it can actually
// be observed, rather than at an endpoint that cannot see it.
//
// RESIDUAL, stated plainly: an agent that writes ~/.zenux/vault.db directly bypasses all of
// this. That is #114 (the master key sits next to the ciphertext), not something this can fix.
import * as os from 'os'
import * as path from 'path'
import * as readline from 'readline'
import * as vault from './lib/vault'
import { maskSecret } from './lib/patterns'
import { append, newEvent } from './lib/audit'

const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')

function audit(event: string, token: string, meta: string, extra: Record<string, unknown> = {}): void {
  try { append(newEvent({ event, tool: 'zenux rotate', token, meta, surface: 'cli', ...extra })) } catch { /* never block on the log */ }
}

// Read one line without echoing it. The new credential is a secret; it must not land in the
// terminal scrollback, which is a place secrets get copied out of.
function promptHidden(question: string): Promise<string> {
  return new Promise(resolve => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true })
    const out = process.stdout as NodeJS.WriteStream & { muted?: boolean }
    const write = (rl as any)._writeToOutput
    ;(rl as any)._writeToOutput = function (s: string) { if (!out.muted) write.call(rl, s) }
    rl.question(question, answer => { out.muted = false; process.stdout.write('\n'); rl.close(); resolve(answer) })
    out.muted = true
    process.stdout.write(question)
  })
}

function prompt(question: string): Promise<string> {
  return new Promise(resolve => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout })
    rl.question(question, a => { rl.close(); resolve(a) })
  })
}

async function main(): Promise<void> {
  const token = process.argv.slice(2).find(a => !a.startsWith('-')) || ''

  if (!token) {
    console.error('usage: zenux rotate <ZNXR_token>')
    console.error('  points an existing token at a new credential, keeping every place the token')
    console.error('  is already written valid. Must be run from a real terminal.')
    console.error('  list your tokens: zenux vault')
    process.exit(1)
  }

  // The gate. An agent's Bash tool call is not a terminal, so this is where it stops.
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    audit('ROTATE_REFUSED', token, 'rotation attempted without a TTY — refused')
    console.error('[zenux] rotate must be run from a real terminal.')
    console.error('[zenux] It replaces the credential behind a token that is already written into')
    console.error('[zenux] your files, silently, with no way back to the old value — so it needs a')
    console.error('[zenux] human at a keyboard, not a pipe. The attempt has been recorded.')
    process.exit(1)
  }

  const meta = vault.meta(token)
  if (!meta) {
    console.error(`[zenux] no such token in this vault: ${token}`)
    process.exit(1)
  }

  console.log('')
  console.log(`  token       ${token}`)
  console.log(`  type        ${meta.type}`)
  console.log(`  bound host  ${meta.allowedHost ?? '(none — a host-less token is not resolved)'}`)
  console.log(`  current     ${meta.preview ?? '(no preview stored)'}`)
  console.log('')
  console.log('  Rotating replaces the credential behind this token. Every file that already')
  console.log('  holds it keeps working and starts authenticating with the NEW value. The old')
  console.log('  value is overwritten in the vault and cannot be recovered from it.')
  console.log('')

  const newValue = (await promptHidden('  new credential (input hidden): ')).trim()
  if (!newValue) {
    audit('ROTATE_REFUSED', token, 'no value supplied')
    console.error('[zenux] nothing entered — no change made.')
    process.exit(1)
  }

  const confirm = (await prompt(`  type the token to confirm (${token}): `)).trim()
  if (confirm !== token) {
    audit('ROTATE_REFUSED', token, 'confirmation did not match')
    console.error('[zenux] confirmation did not match — no change made.')
    process.exit(1)
  }

  const before = meta.preview ?? '(none)'
  const after = maskSecret(newValue)
  const ok = vault.rotate(token, newValue, { preview: after, secretLength: newValue.length })

  if (!ok) {
    audit('ROTATE_REFUSED', token, 'the vault refused the write')
    console.error('[zenux] the vault refused the write — no change made.')
    process.exit(1)
  }

  // Unconditional, and with both previews. A silent credential swap is the worst thing this
  // product could leave unrecorded (#109's rule, applied to the operation that most needs it).
  audit('ROTATED', token, `credential replaced: ${before} -> ${after}`, {
    secretType: meta.type, preview: after, secretLength: newValue.length,
  })

  console.log('')
  console.log(`[zenux] rotated ${token}:  ${before}  ->  ${after}`)
  console.log(`[zenux] recorded in ${path.join(DIR, 'audit.jsonl')} as a ROTATED event.`)
  console.log('[zenux] every file already holding this token now resolves to the new credential.')
}

if (require.main === module) main().catch(e => { console.error(e); process.exit(1) })
