import type { ZnxrEvent } from './types'

export type EventCategory = 'protected' | 'sent' | 'defended' | 'blocked' | 'warning' | 'info'

interface EventMeta {
  title: (ev: ZnxrEvent) => string
  detail: (ev: ZnxrEvent) => string
  icon: string
  color: string
  category: EventCategory
}

export const EVENT_COPY: Record<string, EventMeta> = {
  // #409: the prompt boundary writes this row and nothing here described it, so the headline
  // event of the whole UserPromptSubmit path rendered as the bare string "PROMPT_INTERCEPTED"
  // with an empty detail line. It is listed first because it is the earliest point Zenux can
  // act: the credential is vaulted before the model reads the message at all.
  PROMPT_INTERCEPTED: {
    title: ev => `${ev.secretType ?? 'Credential'} caught in a pasted message`,
    detail: ev => {
      const val = ev.preview ? `${ev.preview}${ev.secretLength ? ` (${ev.secretLength} chars)` : ''}` : 'the credential'
      const tok = ev.token ? ` → ${ev.token}` : ''
      return `${val}${tok} — vaulted and the message refused, so the model never read it. A copy with the token in place was saved for you to resend.`
    },
    icon: '🛡️', color: '#34d399', category: 'protected',
  },
  INTERCEPTED: {
    title: ev => `${ev.secretType ?? 'Secret'} intercepted`,
    detail: ev => {
      const where = [ev.tool, ev.field].filter(Boolean).join(' · ')
      const val = ev.preview ? `${ev.preview}${ev.secretLength ? ` (${ev.secretLength} chars)` : ''}` : 'the secret'
      const tok = ev.token ? ` → ${ev.token.slice(0, 13)}…` : ''
      return `${where ? where + ': ' : ''}${val}${tok} — swapped before Claude ran it.`
    },
    icon: '🛡️', color: '#34d399', category: 'protected',
  },
  OUTPUT_INTERCEPTED: {
    title: ev => `${ev.secretType ?? 'Secret'} caught in output`,
    detail: ev => {
      const val = ev.preview ? `${ev.preview}${ev.secretLength ? ` (${ev.secretLength} chars)` : ''}` : 'a secret'
      return `${val} found in a ${ev.tool ?? 'tool'} response and tokenized before Claude could read it.`
    },
    icon: '🛡️', color: '#34d399', category: 'protected',
  },
  RESPONSE_INTERCEPTED: {
    title: ev => `${ev.secretType ?? 'Secret'} found in API response`,
    detail: () => `A secret appeared in an upstream response. Tokenized before it reached your agent.`,
    icon: '🛡️', color: '#34d399', category: 'protected',
  },
  RESOLVED: {
    title: () => `API call sent securely`,
    detail: ev => `Your agent's request used the real credential${ev.meta ? ` → ${ev.meta.replace('→ ', '')}` : ev.host ? ` → ${ev.host}` : ''}.`,
    icon: '✓', color: '#60a5fa', category: 'sent',
  },
  REFUSED_HOST_MISMATCH: {
    // #267: this event proves a destination did not match a binding. It does not establish
    // that anyone meant harm — most of these are `zenux verify`'s own canary, or an app
    // pointed at a second host. Describe the mechanism and let the reader judge; a counter
    // that cries "attack" at a self-test is one the user learns to ignore before the day a
    // real one lands in it.
    title: () => `Token refused — wrong host`,
    detail: ev => `A token was sent to a host it is not bound to, so the real credential was withheld and the token went out inert. This is also what \`zenux verify\` does on purpose, and what a misconfigured app looks like.${ev.meta ? ` (${ev.meta})` : ''}`,
    icon: '🛡️', color: '#34d399', category: 'defended',
  },
  REFUSED_UNBOUND: {
    title: () => `Token refused — no binding`,
    detail: () => `A token with no recorded destination was refused, so nothing was resolved and nothing left with a real credential in it.`,
    icon: '🛡️', color: '#34d399', category: 'defended',
  },
  PROXY_401_RETRY: {
    title: () => `Auth failed — retrying`,
    detail: ev => `Got a 401 from ${ev.meta ?? 'upstream'}. Retrying with a fresh vault lookup.`,
    icon: '↻', color: '#a78bfa', category: 'info',
  },
  // The key is `ROTATED` because that is the string znxr-rotate.ts actually writes. It was
  // `TOKEN_ROTATED` here and nowhere else, so the one operation the product calls "the worst
  // thing this could leave unrecorded" rendered as the bare word ROTATED with no detail (#409).
  ROTATED: {
    title: () => `Credential rotated`,
    detail: ev => `${ev.meta ?? 'The vault now holds a different plaintext.'} Your agent keeps using the same token, so nothing downstream has to change.`,
    icon: '🔄', color: '#a78bfa', category: 'info',
  },
  VAULT_ERROR: {
    title: () => `Zenux couldn't protect this one`,
    detail: () => `The vault failed to store this secret, so the action was stopped rather than risk leaking it. Your agent may need a retry.`,
    icon: '🔴', color: '#f87171', category: 'blocked',
  },
  RESPONSE_FAIL_CLOSED: {
    title: () => `A response couldn't be checked`,
    detail: ev => `Zenux couldn't scan this response for secrets${ev.meta ? ` (${ev.meta})` : ''}, so it was stopped rather than passed through unchecked.`,
    icon: '🔴', color: '#f87171', category: 'blocked',
  },
  TOFU_BIND: {
    title: ev => `${ev.secretType ?? 'Credential'} bound to ${ev.host ?? 'first host'}`,
    detail: ev => `A token with no pre-set destination was pinned to ${ev.host ?? 'the first host that used it'} on first use. From now on it only resolves there. If that host looks wrong, the credential may have been used somewhere unexpected.`,
    icon: '📍', color: '#fbbf24', category: 'warning',
  },
  HOOK_ERROR: {
    title: () => `Interception hook hit an error`,
    detail: ev => `The PreToolUse hook failed and allowed a call through unchanged${ev.meta ? ` (${ev.meta})` : ''}. It stays fail-open so your work isn't blocked, but this means a secret in that call was not tokenized — worth a look if it repeats.`,
    icon: '⚠️', color: '#fbbf24', category: 'warning',
  },
  // Written once, by the daemon, at the transition — so the log carries the MOMENT protection
  // stopped being verifiable, not only that it currently is not (#309).
  // AES-256-GCM authenticates the entry's own metadata (token, type, allowedHost) as AAD, so a
  // row whose binding was edited in place no longer decrypts. Refusing is the whole point: the
  // alternative is resolving a credential to a destination someone else chose (#115).
  VAULT_TAMPERED: {
    title: () => `A vault entry failed authentication`,
    detail: ev => `${ev.meta ?? 'The entry did not verify under its own metadata.'} Nothing was resolved and nothing was re-sealed — the entry is left exactly as found. Run \`zenux verify\`.`,
    icon: '🔴', color: '#f87171', category: 'blocked',
  },
  GATE_INTEGRITY_FAILED: {
    title: () => `The installed gate no longer matches its manifest`,
    detail: ev => `${ev.meta ?? 'An entrypoint is missing or has changed.'} Until this is resolved, tool calls may be running with nothing inspecting them. Reinstall, then run \`zenux verify\`. This is detection, not prevention — a process running as you can edit the manifest too.`,
    icon: '🔴', color: '#f87171', category: 'blocked',
  },
  RAW_SECRET_EGRESS_BLOCKED: {
    title: ev => `A credential in plaintext was stopped on its way out${ev.host ? ` to ${ev.host}` : ''}`,
    detail: ev => `${ev.secretType ?? 'A recognized credential'} was found in the ${ev.field ?? 'request'} of an outbound request, in plaintext rather than as a ZNXR_ token, and the request was refused. `
      + `That means it reached the network layer without passing through Zenux custody — most often because it was produced DURING execution (a shell expansion, a file read, a subprocess) after the pre-tool scan had already run. `
      + `Nothing was forwarded and the value is not stored here. Let Zenux vault it and send its token instead, or address the request to the credential's own provider over https.`,
    icon: '🛑', color: '#f87171', category: 'blocked',
  },
  EGRESS_SCAN_ERROR: {
    title: () => `An outbound request could not be inspected, so it was refused`,
    detail: ev => `${ev.meta ?? 'The request body could not be decoded.'} Zenux fails closed here on purpose: "we could not look" and "we looked and it was clean" are different answers, and treating them alike is how a boundary quietly stops being one. Resend the request without the encoding, or send the credential as a ZNXR_ token.`,
    icon: '⚠️', color: '#fbbf24', category: 'blocked',
  },
  ROTATE_REFUSED: {
    title: () => `Rotation over HTTP refused`,
    detail: () => `Something asked the local API to point a token at a new credential. Nothing over loopback can tell your agent apart from you, so that route is disabled and the attempt was recorded. Rotation is \`zenux rotate\`, which needs a real terminal.`,
    icon: '⚠️', color: '#fbbf24', category: 'warning',
  },
  CLASSIFIER_SUSPICIOUS: {
    title: () => `Worth a glance`,
    detail: ev => `Something unusual passed through that didn't clearly match a known secret${ev.meta ? `: ${ev.meta.replace(/,/g, ' · ')}` : ''}. Nothing was blocked — just noting it in case it's relevant to you.`,
    icon: '🔬', color: '#94a3b8', category: 'info',
  },
}

/**
 * `Foo_BAR_BAZ` -> `Foo bar baz`. Only for the fallback below.
 */
function humanize(name: string): string {
  const words = String(name).replace(/_/g, ' ').toLowerCase().trim()
  return words ? words[0].toUpperCase() + words.slice(1) : 'Event'
}

export function getEventMeta(ev: ZnxrEvent): EventMeta {
  const known = EVENT_COPY[ev.event]
  if (known) return known
  // An audit log outlives the build that reads it: a machine that has run a different version
  // keeps those rows forever, and this dashboard will be asked to render them. The old fallback
  // printed the raw enum name with an empty line under it, which reads like a bug. Say what is
  // actually known — the name, in words, and whatever the writer recorded — and say plainly
  // that this build does not describe the type, rather than inventing an explanation for an
  // event it does not implement.
  return {
    title: () => humanize(ev.event),
    detail: () => ev.meta
      ? `${ev.meta} (this build has no description for "${ev.event}" — it was written by a different version of Zenux.)`
      : `Recorded as "${ev.event}". This build has no description for that event type; it was written by a different version of Zenux.`,
    icon: '·', color: '#475569', category: 'info' as EventCategory,
  }
}
