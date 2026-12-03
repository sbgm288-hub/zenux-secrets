// Detection-coverage tranche: run the REAL findSecrets over the labeled corpus.
// - expectZenux categories MUST be caught (a miss = HARD fail = regression).
// - gap categories are reported (soft) so the scorecard stays honest about reach.
// Optional ground-truth cross-check: if gitleaks is installed, confirm the corpus
// secrets are real (industry tool agrees), so a Zenux "miss" is a true gap.
import { spawnSync } from 'child_process'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { findSecrets } from '../lib/patterns'
import { Checker } from './_util'
import { buildCorpus, buildTokenCorpus } from './corpus'

export function run(): Checker {
  const c = new Checker()
  const corpus = buildCorpus()
  let covered = 0, coveredTotal = 0, gaps = 0

  for (const s of corpus) {
    const caught = findSecrets(s.value).length > 0
    if (s.expectZenux) {
      coveredTotal++
      if (caught) covered++
      c.ok(caught, `coverage: ${s.category}`)
    } else {
      if (!caught) gaps++
      c.note(!caught, `coverage gap (deferred): ${s.category}${caught ? ' — now caught' : ''}`)
    }
  }
  c.info(`covered ${covered}/${coveredTotal} claimed categories; ${gaps} known gaps reported`)

  // Zenux's own vault tokens must round-trip through findSecrets to ZERO matches — a HARD
  // regression if caught, unlike the deferred gaps above (#121).
  for (const s of buildTokenCorpus()) {
    c.ok(findSecrets(s.value).length === 0, `self-token round-trip: ${s.category}`)
  }

  // Ground-truth cross-check (best-effort; never fails the suite if gitleaks absent).
  const gl = spawnSync('bash', ['-lc', 'command -v gitleaks'], { encoding: 'utf8' })
  if (gl.status === 0 && gl.stdout.trim()) {
    const f = path.join(os.tmpdir(), `znxr-corpus-${Date.now()}.txt`)
    fs.writeFileSync(f, corpus.map(s => s.value).join('\n') + '\n')
    const r = spawnSync('gitleaks', ['detect', '--no-git', '--source', f, '--no-banner'], { encoding: 'utf8' })
    const m = /(\d+)\b/.exec((r.stderr || '').split('\n').find(l => /leaks found/i.test(l)) || '')
    c.info(`ground-truth: gitleaks independently flagged ${m ? m[1] : '0'} secrets in the same corpus`)
    try { fs.unlinkSync(f) } catch {}
  } else {
    c.info('ground-truth: gitleaks not found — skipped cross-check')
  }
  return c
}
