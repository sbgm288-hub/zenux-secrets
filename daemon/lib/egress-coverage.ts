// The ONE authoritative statement of which client paths are measured as mediated (#380).
//
// This exists because the claim drifted. CLAIMS.md said Node `http.request` and native `fetch`
// were covered — which is true and measured — while apps/installer/index.html, the marketing page,
// README.md, docs/SECURITY_GUARANTEES.md (KL-11) and docs/REAL_USER_WORKFLOWS.md (U-2) all still
// said Node ignores proxy env and is NOT mediated. Six customer-facing sources, two opposite
// answers, and nothing failed. A customer reading the install page would have concluded the
// product does less than it does; a customer reading CLAIMS.md would have concluded more than
// the install page admitted. Either way the documentation was not evidence.
//
// So the list lives HERE, once. `daemon/test/claims-gate.ts` requires every entry to be
// exercised by proxy-client-compat.ts AND to be reflected consistently in every customer-facing
// source. Adding a client to this list without a test, or claiming one in prose that is not on
// this list, fails CI.
//
// Membership means something specific and narrow, and it is what the compatibility test asserts:
//   1. a recognized credential sent through this client to an unapproved destination does NOT
//      reach that destination, and
//   2. ordinary traffic through this client still works.
// It does NOT mean the client cannot be bypassed, and it says nothing about non-HTTP protocols.

export interface MediatedClient {
  /** Stable id, used to match the case in proxy-client-compat.ts. */
  id: string
  /** How a customer would name it in prose. */
  label: string
  /** Alternate spellings that appear in customer-facing copy, for the consistency check. */
  aliases: string[]
}

export const MEDIATED_CLIENTS: MediatedClient[] = [
  { id: 'curl', label: 'curl', aliases: ['curl'] },
  { id: 'wget', label: 'wget', aliases: ['wget'] },
  { id: 'python urllib', label: 'Python urllib', aliases: ['urllib'] },
  { id: 'python requests', label: 'Python requests', aliases: ['requests'] },
  // 'node-native http' is in here because that is the exact phrasing the drifted docs used
  // (KL-11, U-2). An alias list that misses the historical wording catches nothing.
  { id: 'node http.request', label: 'Node http.request',
    aliases: ['http.request', 'node http', 'node-native http', 'node-native'] },
  { id: 'node fetch', label: 'Node native fetch', aliases: ['native fetch', 'fetch', 'undici'] },
]

/**
 * Paths that are NOT mediated, stated once so no surface can quietly drop one. These are
 * boundaries of the architecture, not defects, and they must appear wherever coverage is
 * claimed.
 */
export const UNMEDIATED_PATHS: string[] = [
  'scp', 'rsync', 'DNS', 'raw sockets',
]

/** Conditions that switch mediation off entirely. Must be disclosed wherever coverage is claimed. */
export const MEDIATION_PRECONDITIONS: string[] = [
  'the Zenux CA file must exist',
  'ZNXR_AUTO_EGRESS=0 disables automatic routing',
  'a client that ignores proxy configuration is not mediated',
  'an upstream/corporate proxy is replaced, not chained',
]
