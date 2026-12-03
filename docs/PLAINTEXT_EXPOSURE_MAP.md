# Where plaintext credentials exist

> ## ⚠ Scope of this audit
>
> **Audited tree:** `main` @ `0137cc8` plus branch `security/269-posttool-output-redaction`
> @ `b880d0c`.
>
> **Production is NOT this tree.** `zenux-secrets.vercel.app` is deployed from `ed31fa7` on
> `integration/customer-readiness-20260814` — 13 commits and +3129/−618 ahead, **unmerged**
> (#289). It adds Codex support and a **cloud dashboard with device pairing and event sync**.
>
> Consequences for this document:
> - findings about the **local** hook / vault / proxy / egress path hold — that code is
>   materially unchanged on the production branch, and `loadKey()` there still reads the
>   plaintext `vault.key`, so the central finding (#114) applies to the shipped product;
> - the **cloud control plane and the Codex hook path are UNAUDITED**. No adversary, guarantee,
>   test or exposure row below covers them;
> - anything about the **website copy** describes `main`, not the live page.

Every location a real credential exists in the clear, how long, who can read it, and what it
means. Derived by tracing the code and then checking the live install — not from design intent.

Last verified: 2026-08-15, `main` @ `b880d0c`.

**Reader class throughout:** `AGENT` means any process at the user's UID — which includes the AI
agent, every command it runs, and every child of those. Wherever a row says `AGENT`, treat it as
readable by the adversary in `THREAT_MODEL.md` §3 A/B.

---

## The lifecycle, as implemented

```
  credential enters the agent's reach
        │  .env · env var · CI variable · tool output · MCP response · the user's own message
        ▼
  ┌──────────────────────────────────────────────────────────────┐
  │ ① Claude Code writes the tool call to its transcript         │  ← PLAINTEXT, before hooks
  └──────────────────────────┬───────────────────────────────────┘
                             ▼
  ┌──────────────────────────────────────────────────────────────┐
  │ ② PreToolUse hook: detect → issue → splice token             │  ← PLAINTEXT in memory
  └──────────────────────────┬───────────────────────────────────┘
                             ▼
        tool runs with ZNXR_ tokens in place of the secret
                             │
        ┌────────────────────┴────────────────────┐
        ▼                                         ▼
  ┌──────────────────┐                 ┌──────────────────────────┐
  │ ③ vault.db       │                 │ ④ proxy resolves at the  │ ← PLAINTEXT in memory
  │   ciphertext +   │                 │   bound host only        │   and on the wire (TLS)
  │ ⑤ vault.key      │ ← PLAINTEXT KEY └──────────────────────────┘
  └──────────────────┘
```

---

## Exposure table

| # | Location | Form | Lifetime | Readable by | Notes |
|---|---|---|---|---|---|
| ① | `~/.claude/projects/…jsonl` | **plaintext** | permanent | `AGENT`, backups | #256. Written *before* any hook runs. No hook can prevent it. Mode 0600, local. |
| ② | Go hook process memory | plaintext | ms | `AGENT` via `ptrace` (scope=0), root | Unavoidable — something must see the secret to tokenize it |
| ③ | `~/.zenux/vault.db` | AES-256-GCM | permanent | ciphertext: `AGENT` | Safe **only** while ⑤ is safe. It is not. |
| ④ | `~/.zenux/vault.key` | **plaintext key** | permanent | `AGENT` | **KL-1.** Opens ③ entirely. 914/914 measured. |
| ⑤ | Proxy process memory | plaintext | ms per request | `AGENT` via `ptrace`, root | In-process with the daemon |
| ⑥ | The wire to the bound host | plaintext inside TLS | transit | upstream provider, on-path only if TLS broken | G-4 forbids cleartext hops |
| ⑦ | Upstream provider's logs | plaintext | provider's retention | the provider | Out of scope, but real — the credential *is* delivered |
| ⑧ | `znxr-restore` output + `.znxr-bak` | **plaintext** | permanent | `AGENT` | Deliberate. TTY-gated (T-13). The `.znxr-bak` is the *tokenized* copy, not the secret. |
| ⑨ | Tool output, pre-PostToolUse | plaintext | that turn | model context, transcript | KL-3. Already executed. |
| ⑩ | The user's own files (`.env` etc.) | plaintext until tokenized | until a hook rewrites it | `AGENT` | Zenux only sees a file when a tool call touches it |
| ⑪ | Environment variables of the agent's shell | plaintext | process lifetime | `AGENT`, `/proc/<pid>/environ` | Zenux does not scan or scrub the environment |

---

## Verified clean

Checked on the live install, not assumed.

| Location | Result |
|---|---|
| `~/.zenux/audit.jsonl` | Masked previews only (≤ first 4 + last 4 chars; fully redacted under 16 chars, #53). No plaintext. `test/key-custody.ts` asserts per issuance. |
| `~/.zenux/vault.db` `preview` field | Same mask. Migrated for pre-#53 entries (#245). |
| `~/.zenux/blocked-prompts/` | **19 files, 19 `ZNXR_` tokens, 0 raw credential-shaped matches** across Anthropic / GitHub / Stripe / AWS shapes. The prompt hook writes the message back with tokens already substituted. |
| Dashboard API (`/api/vault`, `/api/audit`) | `enc` stripped (`vault.ts:392`). No resolve verb exists. |
| `ZNXR_` token itself | HMAC-SHA256 truncated to 24 hex chars — not reversible, not derived from the secret in any recoverable way. |
| Proxy env prefix in Bash commands | Contains CA **paths**, never key material. |

---

## The two that matter

Everything above reduces to two facts.

**④ makes ③ decorative.** The vault is encrypted with a key stored beside it, readable by the
attacker. Rows ①–⑪ would still contain what they contain if the vault were plaintext. This is
the whole of #114 / #283 / #282.

**① is upstream of Zenux entirely.** Even with ④ fixed, Claude Code has already written the
plaintext to its transcript before the hook is invoked. Zenux can never be the only thing
standing between an agent and a credential *that agent has already been given*; it narrows what
the agent can do with one going forward.

Both belong in any honest description of the product. Neither is currently hidden — ① is on the
landing page as #256, and ④ as #114.

---

## What would change the map

- **#282 (broker UID):** ④ leaves the `AGENT` column. ③ becomes genuinely protective. ② and ⑤
  move to a UID the agent cannot `ptrace`.
- **#269 (PostToolUse output rewrite):** narrows ⑨.
- **Nothing planned changes ①.** It requires a change in Claude Code itself.
