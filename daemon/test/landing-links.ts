// Every same-origin link the customer can click on the install landing page must resolve to
// something this project actually serves (#444).
//
// `/dashboard` was linked FOUR times from index.html — the nav, two buttons and a quick-link —
// and returned 404 on the live site, because apps/installer has no such file and vercel.json
// had no redirect for it. Nothing checked, because every existing landing test asks about the
// CONTENT of the page (legal-pages.ts, installer-landing-https-gate.ts) and none about whether
// its links go anywhere.
//
// Hermetic on purpose: it resolves against the deployed file set and vercel.json rather than
// fetching the site, so it fails in the PR that breaks a link rather than after a deploy.
import * as fs from 'fs'
import * as path from 'path'

let pass = 0, fail = 0
const check = (cond: boolean, msg: string) => {
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${msg}`)
  cond ? pass++ : fail++
}

const ROOT = path.resolve(__dirname, '..', '..')
const INSTALLER = path.join(ROOT, 'apps', 'installer')
const html = fs.readFileSync(path.join(INSTALLER, 'index.html'), 'utf8')
const vercel = JSON.parse(fs.readFileSync(path.join(INSTALLER, 'vercel.json'), 'utf8'))

const routed = new Set<string>()
for (const key of ['redirects', 'rewrites']) {
  for (const r of (vercel[key] || [])) if (typeof r.source === 'string') routed.add(r.source)
}

// Same-origin hrefs only. Absolute URLs are somebody else's uptime; fragments are in-page and
// are checked separately below.
const hrefs = [...new Set(Array.from(html.matchAll(/href="([^"]+)"/g), m => m[1]))]
const local = hrefs.filter(h => h.startsWith('/'))
check(local.length > 0, 'the landing page has same-origin links to check')

for (const href of local) {
  const clean = href.split(/[?#]/)[0]
  const served = fs.existsSync(path.join(INSTALLER, clean.replace(/^\//, '')))
  check(served || routed.has(clean),
    `${href} resolves — a served file, or a vercel.json redirect/rewrite`)
}

// An in-page anchor that names no element is the same defect one level down.
const ids = new Set(Array.from(html.matchAll(/\sid="([^"]+)"/g), m => m[1]))
for (const href of hrefs.filter(h => h.startsWith('#') && h.length > 1)) {
  check(ids.has(href.slice(1)), `${href} points at an element that exists on the page`)
}

console.log(`\nlanding links: ${pass} pass, ${fail} fail`)
process.exit(fail ? 1 : 0)
