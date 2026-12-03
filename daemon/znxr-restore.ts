// znxr-restore <file...> — the inverse of the hook. Rewrites ZNXR_ tokens in the
// given file(s) back to their real secrets from the local vault. Use it when you
// uninstall Zenux (or move a config off the box) and need the plaintext values
// back — without it, tokenized .env/config files are stranded (#36).
//
// Writes a <file>.znxr-bak copy of the tokenized version first, so the step is
// reversible. Unknown tokens (not in this vault) are left untouched.

import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import * as vault from './lib/vault'
import { tokenizedFiles } from './lib/tokenized-files'
import * as readline from 'readline'

const DIR = process.env.ZENUX_DIR || path.join(os.homedir(), '.zenux')
const AUDIT = path.join(DIR, 'audit.jsonl')

const TOKEN_RE = /ZNXR_[0-9a-f]{24}/g

function restoreFile(file: string): { restored: number; unknown: number } {
  const text = fs.readFileSync(file, 'utf8')
  let restored = 0
  let unknown = 0
  const out = text.replace(TOKEN_RE, tok => {
    const secret = vault.resolve(tok)
    if (secret == null) { unknown++; return tok }
    restored++
    return secret
  })
  if (restored > 0) {
    fs.writeFileSync(file + '.znxr-bak', text)               // keep the tokenized version
    fs.writeFileSync(file, out)
  }
  return { restored, unknown }
}

// Which files currently hold tokens now lives in lib/tokenized-files.ts (#196): the daemon
// status and the PostToolUse reminder answer the same question, and three surfaces with three
// private ideas of what counts is how a warning surface starts contradicting itself.

function main() {
  const argv = process.argv.slice(2)
  const all = argv.includes('--all')
  const list = argv.includes('--list')
  let files = argv.filter(a => !a.startsWith('-'))

  if (list || all) {
    const found = tokenizedFiles()
    if (found.length === 0) {
      console.log('[znxr] no file on this machine currently holds a ZNXR_ token.')
      return
    }
    console.log(`[znxr] ${found.length} file(s) currently hold ZNXR_ tokens:`)
    for (const f of found) console.log(`         ${f}`)
    if (list) {
      console.log('[znxr] any program that reads these — npm run dev, a systemd unit, a Docker build —')
      console.log('       gets an inert token and will fail to authenticate. Run with --all to put the')
      console.log('       real secrets back (a .znxr-bak copy is written first).')
      return
    }
    files = found
  }

  if (files.length === 0) {
    console.error('usage: znxr-restore <file> [file...]')
    console.error('       znxr-restore --list    show which files currently hold tokens')
    console.error('       znxr-restore --all     restore every file that holds tokens')
    console.error('  replaces ZNXR_ tokens with their real secrets from the local vault.')
    console.error('  writes <file>.znxr-bak before changing anything.')
    process.exit(1)
  }
  // Restoring turns an inert capability back into plaintext on disk. It is an
  // explicit recovery operation, not an agent/tool capability. Refuse
  // non-interactive callers so a compromised agent cannot silently invoke the
  // release path through a pipe, hook, or background child process.
  if (!process.stdin.isTTY || !process.stdout.isTTY) {
    console.error('[znxr] restore requires an interactive terminal; plaintext release was withheld')
    process.exit(2)
  }
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout })
  rl.question('[znxr] This writes real secrets to disk. Type RESTORE to continue: ', answer => {
    rl.close()
    if (answer.trim() !== 'RESTORE') {
      console.error('[znxr] confirmation not received; no files changed')
      process.exit(2)
    }
    performRestore(files)
  })
}

function performRestore(files: string[]) {
  let total = 0
  for (const f of files) {
    try {
      const { restored, unknown } = restoreFile(f)
      total += restored
      const extra = (unknown ? `, ${unknown} unknown token(s) left as-is` : '')
      const bak = (restored ? ` (backup: ${f}.znxr-bak)` : '')
      console.log(`[znxr] ${f}: restored ${restored} secret(s)${extra}${bak}`)
    } catch (e) {
      console.error(`[znxr] ${f}: ${(e as Error).message}`)
    }
  }
  if (total > 0) console.log('[znxr] done — the real secrets are back on disk. Remove the .znxr-bak files once you have verified the result.')
}

main()
