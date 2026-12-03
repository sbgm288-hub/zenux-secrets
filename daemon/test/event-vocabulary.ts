// #409 — every event Zenux can write must have dashboard copy.
//
// `getEventMeta()` falls back to rendering the raw event string with an empty detail line, so a
// missing entry is not a crash and not a test failure anywhere — it is a row that reads
// "PROMPT_INTERCEPTED" with nothing under it. That is how the headline event of the entire
// UserPromptSubmit path shipped with no description at all: the code that WRITES an event and
// the code that EXPLAINS it live in different packages, and nothing connected them.
//
// So connect them here, by scanning the sources rather than maintaining a hand-written list —
// a list would have exactly the same drift problem one level up.
import * as fs from 'fs'
import * as path from 'path'
import { Checker } from './_util'

const ROOT = path.resolve(__dirname, '..')
const DASHBOARD_META = path.resolve(ROOT, '..', 'apps', 'dashboard', 'src', 'eventMeta.ts')

/** Files that can call audit.append(). Test fixtures are excluded — they invent event names. */
function producerSources(): string[] {
  const out: string[] = []
  const walk = (dir: string) => {
    for (const name of fs.readdirSync(dir)) {
      const full = path.join(dir, name)
      const st = fs.statSync(full)
      if (st.isDirectory()) {
        if (['node_modules', 'test', 'demo', 'hook-go'].includes(name)) continue
        walk(full)
      } else if (name.endsWith('.ts')) out.push(full)
    }
  }
  walk(ROOT)
  return out
}

export function run(): Checker {
  const c = new Checker()

  // Producers do not all name their events the same way: the hooks pass `event: 'NAME'` to
  // newEvent(), znxr-rotate.ts passes the name as the first argument to a local audit() helper,
  // and znxr-proxy.ts passes it to record() against a union type. A regex for one of those
  // shapes is how `ROTATED` went undescribed while `TOKEN_ROTATED` — a name nothing has ever
  // written — sat in eventMeta looking correct. So: collect every SCREAMING_SNAKE string
  // literal in a file that can reach audit.append(), then subtract the things that are
  // obviously not events.
  // …including environment VARIABLE names, which share the shape exactly. `NO_PROXY` and
  // `ALL_PROXY` entered a producer source when #380 started merging the developer's proxy
  // settings, and were immediately reported as undescribed events.
  const NOT_EVENTS = /^(?:ZNXR|ZENUX|NODE|HTTP|SIG|TLS|E[A-Z]{4,}$|SHA256|UTF|JSON|GET|POST)|_PROXY$/
  const emitted = new Set<string>()
  for (const file of producerSources()) {
    const src = fs.readFileSync(file, 'utf8')
    if (!src.includes('newEvent(') && !src.includes('append(')) continue
    for (const m of src.matchAll(/'([A-Z][A-Z0-9_]{4,})'/g)) {
      if (!NOT_EVENTS.test(m[1])) emitted.add(m[1])
    }
  }
  // The Go PreToolUse hook is the other writer; it builds the same rows with Go string literals.
  const goMain = path.join(ROOT, 'hook-go', 'main.go')
  if (fs.existsSync(goMain)) {
    const src = fs.readFileSync(goMain, 'utf8')
    for (const m of src.matchAll(/Event: *"([A-Z][A-Z_]{3,})"/g)) emitted.add(m[1])
    for (const m of src.matchAll(/"(INTERCEPTED|OUTPUT_INTERCEPTED|HOOK_ERROR|VAULT_ERROR|VAULT_TAMPERED)"/g)) emitted.add(m[1])
  }
  // Written only by the suite's own liveness probe, not by the product.
  emitted.delete('TEST_ROW')

  c.ok(emitted.size >= 8, `found ${emitted.size} event types across the producers (a much smaller number means the scan broke, not that the product shrank)`)

  const meta = fs.readFileSync(DASHBOARD_META, 'utf8')
  const described = new Set([...meta.matchAll(/^ {2}([A-Z][A-Z_]{3,}): \{$/gm)].map(m => m[1]))

  for (const name of [...emitted].sort()) {
    c.ok(described.has(name), `${name} has dashboard copy — otherwise it renders as its own raw name with an empty detail`)
  }

  // Copy for an event nothing writes ANY MORE is not dead weight: the dashboard renders
  // `~/.zenux/audit.jsonl`, which on a real machine contains rows written by older builds. This
  // is not hypothetical — the live audit log on the development machine holds 7 REFUSED_UNBOUND
  // rows, and deleting that entry would make all 7 render as a raw enum name with an empty
  // detail line, which is the exact defect #409 was filed about.
  //
  // So retention is a DECISION, recorded here, rather than a soft gap re-reported every run: a
  // gap nobody can act on trains people to skim the gap list, and the five real ones below
  // deserve better than that. A newly-unused name still reports, because that one IS actionable
  // — it means a producer was removed or renamed in this change.
  const RETAINED_FOR_HISTORICAL_ROWS = new Set([
    'CLASSIFIER_SUSPICIOUS', 'REFUSED_UNBOUND', 'RESPONSE_FAIL_CLOSED', 'RESPONSE_INTERCEPTED',
  ])
  for (const name of [...described].sort()) {
    if (emitted.has(name)) continue
    if (RETAINED_FOR_HISTORICAL_ROWS.has(name)) {
      c.ok(true, `${name} copy is retained on purpose so historical audit rows still render`)
      continue
    }
    c.note(true, `eventMeta describes ${name}, which no current producer writes (proxy-only or legacy — check before deleting)`)
  }

  return c
}

if (require.main === module) {
  const c = run()
  for (const l of c.lines) console.log(l)
  console.log(`\n${c.pass}/${c.pass + c.fail} passed, ${c.soft} note(s)`)
  process.exit(c.fail === 0 ? 0 : 1)
}
