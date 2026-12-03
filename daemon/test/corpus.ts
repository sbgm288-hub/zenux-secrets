// Labeled secret corpus spanning the categories industry scanners (gitleaks/trufflehog)
// detect. `expectZenux` marks the categories Zenux currently claims to cover (the 7 vendor
// shapes + private keys). The rest are known gaps, measured honestly, not hidden.
//
// Every value is fragment-assembled (no literal secret in this source). Tails are made
// generously long so a too-short fixture can never produce a FALSE "miss" (the 31-vs-32
// bug we hit doing this by hand).
import { j, rnd } from './_util'

export interface Sample {
  category: string
  value: string
  expectZenux: boolean   // should Zenux's current detectors catch it?
}

const hex = (n: number) => {
  const a = '0123456789abcdef'
  let s = ''
  for (let i = 0; i < n; i++) s += a[Math.floor(Math.random() * a.length)]
  return s
}

// Zenux's own vault tokens — these must NEVER be re-detected as a secret (#121: a ZNXR_
// token sitting in a connection-string shape passed isLikelyConnPassword and got re-vaulted,
// corrupting a token already written into the user's files). A HARD regression if caught,
// unlike the deferred `expectZenux: false` gaps above.
export function buildTokenCorpus(): Sample[] {
  return [
    { category: 'ZNXR_ token (bare)',              expectZenux: false, value: j('ZNXR_', hex(24)) },
    { category: 'ZNXR_ token (connection string)', expectZenux: false, value: j('postgres://appuser:', 'ZNXR_', hex(24), '@db.prod.internal:5432/main') },
    { category: 'ZNXR_ token (basic-auth URL)',     expectZenux: false, value: j('https://admin:', 'ZNXR_', hex(24), '@internal.example.com/api') },
  ]
}

const pemBody = '\n' + rnd(64) + '\n' + rnd(64) + '\n' + rnd(20) + '\n'

export function buildCorpus(): Sample[] {
  return [
    // --- categories Zenux covers (expect CAUGHT) ---
    { category: 'Anthropic API key',   expectZenux: true,  value: j('s','k','-ant-','api03-', rnd(30)) },
    { category: 'OpenAI legacy key',   expectZenux: true,  value: j('s','k','-','T3BlbkFJ', rnd(40)) },
    { category: 'OpenAI project key',  expectZenux: true,  value: j('s','k','-','proj-', rnd(31), '4') },
    { category: 'AWS access key id',   expectZenux: true,  value: j('A','K','IA', rnd(16).toUpperCase().replace(/[^A-Z0-9]/g,'A')) },
    { category: 'AWS secret access key', expectZenux: true, value: j('A','WS_SECRET_ACCESS_KEY=', rnd(40)) },
    { category: 'Stripe live secret',  expectZenux: true,  value: j('s','k','_live_', rnd(24)) },
    { category: 'Slack bot token',     expectZenux: true,  value: j('xox','b-', rnd(12), '-', rnd(12)) },
    { category: 'GitHub classic PAT',  expectZenux: true,  value: j('gh','p_', rnd(40)) },
    { category: 'Google API key',      expectZenux: true,  value: j('AI','za', rnd(35)) },
    { category: 'RSA private key',     expectZenux: true,  value: j('-----','BEGIN ','RSA ','PRIVATE',' KEY','-----', pemBody, '-----','END ','RSA ','PRIVATE',' KEY','-----') },
    { category: 'OpenSSH private key', expectZenux: true,  value: j('-----','BEGIN ','OPENSSH ','PRIVATE',' KEY','-----', pemBody, '-----','END ','OPENSSH ','PRIVATE',' KEY','-----') },
    { category: 'PGP private key',     expectZenux: true,  value: j('-----','BEGIN ','PGP ','PRIVATE',' KEY',' BLOCK','-----', pemBody, '-----','END ','PGP ','PRIVATE',' KEY',' BLOCK','-----') },

    // --- high-confidence prefixed tokens (now covered, #11) ---
    { category: 'GitHub fine-grained', expectZenux: true,  value: j('github','_pat_', rnd(22), '_', rnd(59)) },
    { category: 'GitLab PAT',          expectZenux: true,  value: j('glpat','-', rnd(20)) },
    { category: 'SendGrid key',        expectZenux: true,  value: j('SG','.', rnd(22), '.', rnd(43)) },
    { category: 'npm token',           expectZenux: true,  value: j('npm','_', rnd(36)) },
    { category: 'DigitalOcean token',  expectZenux: true,  value: j('dop','_v1_', rnd(64)) },
    // --- known gaps (expect MISS — FP-prone or stateless; measured, not fixed this cycle) ---
    { category: 'JWT',                 expectZenux: false, value: j('eyJ','hbGciOiJIUzI1NiJ9.','eyJzdWIiOiIxIn0.', rnd(32)) },
    { category: 'Twilio API key',      expectZenux: true,  value: j('SK', hex(32)) },
    { category: 'Mailgun API key',     expectZenux: true,  value: j('key-', hex(32)) },
    { category: 'Datadog API key',     expectZenux: false, value: j('DD_API_KEY=', hex(32)) },
    { category: 'Postgres conn (pwd)', expectZenux: true,  value: j('postgres://','appuser:', rnd(12), '@db.prod.internal:5432/main') },
    { category: 'Basic-auth in URL',   expectZenux: true,  value: j('https://','admin:', rnd(12), '@internal.example.com/api') },
  ]
}
