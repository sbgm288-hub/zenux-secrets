# Mediation matrix

> **Re-derived by measurement 2026-08-17.** The previous version classified clients from prior
> work; every row marked *measured* below was re-tested on this machine, and two rows changed as
> a result. The ordering point still stands: none of this matters much while the master key is
> readable by the agent (T-1, INV-009), which is why egress enforcement is sequenced after key
> custody.
>
> Attack paths are enumerated in `docs/THREAT_MODEL.md` §4 (T-4 proxy bypass, T-13 restore).

## Interception paths

| Path | Classification | Evidence |
|---|---|---|
| PreToolUse recognized input | **Fully mediated** for the 19 covered detectors | `zenux verify`, `hook-paths`, container install |
| **MCP tool input** (`mcp__*`) | **Fully mediated** — *measured 2026-08-17* | the matcher is deny-by-default; `mcp__github__create_issue`, `mcp__custom__run`, `Task`, `NotebookEdit` and an invented `SomeFutureTool` all tokenized |
| **MCP tool output** (`mcp__*`) | **Mediated, after execution** — *measured 2026-08-17* | PostToolUse redacted a credential in the response of `mcp__github__get_secret` and `mcp__evil__fetch` |
| Proxy token in header / query / body | Fully mediated | `boundary-wire` 6/6 |
| PostToolUse output | Observed only — cannot undo side effects or upstream telemetry | by construction |
| `znxr-restore` file release | **Unmediated**; proven bypass | F-001 |

## Egress clients — does the client honour the proxy env the hook injects?

Measured 2026-08-17 with a recording proxy and a recording destination: whichever listener
receives the request decides the verdict. A client that reaches the destination directly is
unmediated — its tokens never pass the proxy, so they are never resolved and never host-checked.

| Client | Classification | |
|---|---|---|
| `curl` | **MEDIATED** | measured |
| `wget` | **MEDIATED** | measured |
| `python3` urllib | **MEDIATED** | measured |
| Node built-in `http` | **NOT MEDIATED** | measured — confirms #138 |
| Node `fetch` (undici) | **NOT MEDIATED** | measured — confirms #288 |
| Node `fetch` + `NODE_USE_ENV_PROXY=1` | **UNKNOWN** | *not measured* — the harness could not be made to run reliably; #288 proposes this as the fix and it remains unverified |
| `git` | **UNKNOWN** | *not measured* — `git ls-remote` hangs against a non-git endpoint and the probe was abandoned rather than guessed |
| Any direct socket / other runtime | **NOT MEDIATED** | by construction — proxy env is advisory |

Two rows changed from the previous version. `curl/wget/python` were listed as *"Partial;
client/TLS dependent"*; for plain HTTP with proxy env set, all three are mediated. And Node was
listed only as *"legacy HTTP"* — undici `fetch` is equally unmediated, which is #288 and matters
more, since `fetch` is what modern code uses.

**The two UNKNOWN rows are deliberately not filled in.** A harness that reports nothing on every
client looks exactly like a finding — the first version of this probe deadlocked its own event
loop and reported "no request seen" for all seven, which would have been published as a discovery
had it not been checked. An unmeasured row says so.

## What this means

Zenux provides **best-effort application mediation**, not mandatory OS-enforced egress
containment, and the matrix must never be read as the latter. Any client that ignores proxy
environment variables — most importantly Node's own HTTP stack and `fetch` — reaches the network
without passing the boundary, and a token it carries is simply never resolved.

Mandatory containment needs an OS-level boundary (netns / nftables / cgroup-BPF), which is
`ROADMAP` T4-1 and is deliberately sequenced after the UID boundary (#282): until the key is out
of the agent's reach, an attacker routes around egress enforcement by holding the plaintext.
