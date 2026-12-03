// Sets up a scratch Claude Code project that wires only the znxr PostToolUse hook
// (so a real CLI session's tool OUTPUT is scanned), plus a file whose CONTENTS
// hold a fake AWS-style key (assembled at runtime, never a literal here).
import * as fs from 'fs'

const proj = '/tmp/znxr-cli-test'
const j = (...p: string[]) => p.join('')

fs.mkdirSync(proj + '/.claude', { recursive: true })

const daemonDir = __dirname
const hookCmd = `ZENUX_DIR=/tmp/znxr-live2 ${daemonDir}/node_modules/.bin/ts-node --transpile-only ${daemonDir}/znxr-post-hook.ts`
const settings = { hooks: { PostToolUse: [{ matcher: '*', hooks: [{ type: 'command', command: hookCmd }] }] } }
fs.writeFileSync(proj + '/.claude/settings.json', JSON.stringify(settings, null, 2))

// Fake key in FILE CONTENT (not in any command) so the PreToolUse gate never sees it.
const fakeKey = j('A', 'K', 'IA', 'CLITEST0123456AB')
fs.writeFileSync(proj + '/config.txt', `# sample app config\naws_access_key_id = ${fakeKey}\nregion = us-east-1\n`)

console.log('scratch project ready at', proj)
console.log('settings:', proj + '/.claude/settings.json')
console.log('secret-bearing file:', proj + '/config.txt (key len ' + fakeKey.length + ')')
