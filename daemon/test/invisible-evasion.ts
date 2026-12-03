// #206 — one invisible character must not defeat detection.
//
// Measured on the shipped 0.2.4 build: the same Anthropic canary with a single U+200B inserted
// at offset 20 went from detected to undetected. The control — the identical probe without the
// character — was caught, which is what makes that evidence rather than an assertion.
//
// It is the cheapest bypass in the product. #205 needs >10,000 levels of nesting, #207 needs
// ~29MB of payload; this needs one character a human cannot see. It also fires innocently:
// a credential pasted from a rich-text source can carry zero-width characters the user never
// typed, and the gate would silently miss it.
//
// Both runtimes are exercised as real processes, because the CLI path runs the Go binary and
// the plugin path runs the Node bundle — a fix in one is not a fix in the other (#122). Here
// that is more than a formality: Go string offsets are BYTES and a zero-width character is
// three bytes in UTF-8, while JS offsets are UTF-16 code units. The index maps genuinely differ,
// and getting one wrong corrupts every replacement offset rather than merely missing a match.

import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { Checker, j, rnd } from './_util'

const ZWSP = '​'

export function run(): Checker {
  const c = new Checker()
  const goBin = path.resolve(__dirname, '..', 'hook-go', 'hook')
  const nodeHook = path.resolve(__dirname, '..', 'znxr-hook.ts')

  // Fragment-assembled so this file never holds a contiguous credential shape (CONTRIBUTING).
  const mkSecret = () => j('s', 'k', '-', 'ant', '-', 'api03-', rnd(40))

  interface Impl { name: string; run: (payload: string, dir: string) => string }
  const impls: Impl[] = []
  if (fs.existsSync(goBin)) {
    impls.push({
      name: 'go',
      run: (payload, dir) => spawnSync(goBin, { input: payload, encoding: 'utf8',
        env: { ...process.env, ZENUX_DIR: dir } }).stdout || '',
    })
  }
  impls.push({
    name: 'ts',
    run: (payload, dir) => spawnSync('npx', ['tsx', nodeHook], { input: payload, encoding: 'utf8',
      env: { ...process.env, ZENUX_DIR: dir } }).stdout || '',
  })

  for (const impl of impls) {
    // Control first. If the clean secret is NOT caught, the probe proves nothing about the
    // obfuscated one — a false pass here would be worse than no test.
    {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-inv-'))
      const secret = mkSecret()
      const out = impl.run(JSON.stringify({
        tool_name: 'Write', tool_input: { file_path: '/tmp/a.env', content: `KEY=${secret}` },
      }), dir)
      c.ok(/ZNXR_[0-9a-f]{24}/.test(out), `${impl.name}: CONTROL — a clean credential is detected`)
      c.ok(!out.includes(secret), `${impl.name}: CONTROL — the clean credential does not survive`)
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // The bypass.
    {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-inv-'))
      const secret = mkSecret()
      const obfuscated = secret.slice(0, 20) + ZWSP + secret.slice(20)
      const out = impl.run(JSON.stringify({
        tool_name: 'Write', tool_input: { file_path: '/tmp/b.env', content: `KEY=${obfuscated}` },
      }), dir)
      c.ok(/ZNXR_[0-9a-f]{24}/.test(out),
        `${impl.name}: a credential split by U+200B is still detected`)
      c.ok(!out.includes(obfuscated),
        `${impl.name}: the obfuscated credential does not survive into the tool input`)
      c.ok(!out.includes(secret),
        `${impl.name}: nor does the cleaned credential`)
      // The invisible character must go with it, or the rewrite leaves a fingerprint of the
      // evasion attempt sitting in the user's file next to the token.
      const updated = (() => {
        try { return JSON.parse(out)?.hookSpecificOutput?.updatedInput?.content ?? '' } catch { return '' }
      })()
      c.ok(updated === '' || !updated.includes(ZWSP),
        `${impl.name}: the invisible character is removed along with the secret`)
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // Surrounding text must be preserved exactly — an off-by-one in the index map would eat a
    // neighbouring character, which is the failure mode this mapping is most likely to have.
    {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-inv-'))
      const secret = mkSecret()
      const obfuscated = secret.slice(0, 12) + ZWSP + secret.slice(12)
      const out = impl.run(JSON.stringify({
        tool_name: 'Write', tool_input: { file_path: '/tmp/c.env', content: `PREFIX=[${obfuscated}]SUFFIX` },
      }), dir)
      const updated = (() => {
        try { return JSON.parse(out)?.hookSpecificOutput?.updatedInput?.content ?? '' } catch { return '' }
      })()
      c.ok(updated.startsWith('PREFIX=[') && updated.endsWith(']SUFFIX'),
        `${impl.name}: text on both sides of the secret is preserved exactly (got ${JSON.stringify(updated.slice(0, 12))}…)`)
      fs.rmSync(dir, { recursive: true, force: true })
    }

    // A string of invisible characters with no credential must not invent a match.
    {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'znxr-inv-'))
      const out = impl.run(JSON.stringify({
        tool_name: 'Write', tool_input: { file_path: '/tmp/d.txt', content: `hello${ZWSP}world${ZWSP}` },
      }), dir)
      c.ok(!/ZNXR_/.test(out), `${impl.name}: invisible characters alone do not produce a token`)
      fs.rmSync(dir, { recursive: true, force: true })
    }
  }

  c.ok(impls.length >= 1, `at least one runtime was exercised (${impls.map(i => i.name).join(', ')})`)
  // Silence here would be the bug: without daemon/hook-go/hook this tranche quietly covers only
  // the Node half, and the CLI install runs the Go binary. CI builds it (daemon-suite job);
  // locally, `cd daemon/hook-go && go build -o hook .` restores full coverage.
  c.note(!impls.some(i => i.name === 'go'),
    'the Go runtime was exercised (absent binary = half the coverage, silently)')
  return c
}
