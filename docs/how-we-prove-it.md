# How we prove Zenux works

Zenux is a security product. The burden is not to *claim* it stops credential leakage — it is to
let a skeptical security engineer **verify** it, on a machine they pick, without trusting our
dashboard or our word. This document states how we prove each guarantee, why we prove it that
way, and how that measures up against how the strongest products in this field establish
credibility.

The governing principle: **prove properties at the sink (the real endpoint — file bytes, wire
bytes, the vault), with adversarial inputs — never against the audit log or the dashboard.**
Under our own threat model the audit log is attacker-mutable (same user account), so a guarantee
"proven" against it is not evidence. Everything below asserts on the endpoint that can't be
forged.

## The three artifacts a buyer can run

1. **Buyer-runnable demo** — `daemon/demo/zenux-prod-demo.ts`. No mocks: a real host-bound token
   resolves to the real credential at its bound provider host and stays an inert token when sent
   to an attacker host. Runs in a throwaway vault on any machine, including a fresh VM the buyer
   chooses.
2. **Conformance report** — `daemon/test/conformance.ts`. Emits a claim-by-claim table: each
   stated guarantee → the sink where it is verified → the live PASS/FAIL from the real test code.
   This is the connective tissue between `SECURITY.md` and the suite.
3. **Full proof suite** — `daemon/test/run.ts`. In-process guarantee checks plus wire/OS-level
   standalone proofs (the egress proxy, the boundary wire-capture, the fail-safe hook spawned
   with the daemon down, the uninstall teardown). Fails the build on any regression.

```bash
cd daemon && npm install
npx ts-node --transpile-only demo/zenux-prod-demo.ts     # watch it work
npx ts-node --transpile-only test/conformance.ts         # the claim-by-claim report
npx ts-node --transpile-only test/run.ts                 # the full gate
```

## How the leaders prove efficacy — and how we match each

Researched against how the recognized products in AI security, secret scanning, and AI governance
establish trust. Five patterns; each row is what they do, why, and our stance.

| # | What the leaders do | Why | Zenux today | Planned |
|---|---------------------|-----|-------------|---------|
| 1 | **Publish a reproducible benchmark** with an open dataset incl. deliberate look-alikes ("hard negatives"), explicitly not-trained-on (Lakera PINT: 4,314 inputs, public, scored vs AWS/Azure). | A number anyone can reproduce beats a claim; hard negatives keep false-positive rates honest. | 493-file false-positive corpus at 0 FP, gating the build. | A public detection corpus + a printed **recall** number (see "the honest number" below). |
| 2 | **Report precision AND recall**, and admit no tool has both high (independent studies: TruffleHog ~55%/94%, Gitleaks ~49%/90%). | One honest number-pair is worth more than any adjective; recall is the metric a detector lives or dies on. | Precision side is strong (0 FP). | The recall half — what we *miss* — measured and tracked. |
| 3 | **Independent red-team**, results mapped to a standard attack catalog (MITRE ATT&CK / **ATLAS**). | An outside attacker measuring coverage against a named list is far stronger than self-testing. | Internal adversarial tranches (evasion, proxy-hardening, boundary-wire). | External pen-test once there is a paying pilot. |
| 4 | **Framework mapping** — OWASP LLM Top 10, NIST AI RMF, MITRE ATLAS, SOC 2, ISO 42001. | Buyers slot a new tool into a taxonomy they already trust. | See the mapping below. | Formal SOC 2 path pre-onboarding. |
| 5 | **Buyer-run proof-of-value** beats vendor docs — the research is explicit that *reproducible traces against the buyer's own system* are the strongest evidence. | Removes "trust us" entirely. | `demo/zenux-prod-demo.ts` + `test/conformance.ts` are exactly this — our biggest asset. | Package them as a one-command "run this on your box" kit. |

The takeaway: our differentiator is not a slicker dashboard — it is that **every claim is
reproducible at the sink on the buyer's own machine.** That is Pattern 5, and it is the pattern
the field rates highest.

## The honest number (precision and recall, defined)

- **Precision** — of everything we flagged, what fraction were real secrets? (Wrong flags =
  *false positives*; ours is 0 over 493 files, because false positives corrupt the user's files.)
- **Recall** — of all the real secrets that existed, what fraction did we catch? (Misses =
  *false negatives*.) This is the number we do **not** yet publish, and the one a serious buyer
  will ask for first.

We say plainly: detection is pattern-based and therefore **recall-bounded**. A custom format, a
secret split across two tool calls, or a novel encoding can evade it. We will publish a recall
number against an adversarial corpus and track it over time rather than imply completeness. The
planned **Exact Data Match** path (a buyer registers their real secrets as salted fingerprints)
raises recall toward 100% *for registered secrets*, independent of format — that is the principled
fix, not "more regexes."

## Framework mapping

- **OWASP LLM Top 10 — Sensitive Information Disclosure (LLM02):** Zenux's core control. Secrets in
  tool input are tokenized before the tool runs; resolution is host-bound at egress. Directly
  addresses credential disclosure by an agent.
- **MITRE ATLAS — Exfiltration:** the host-binding exfil guard (G4/G5) is an exfiltration control —
  a bound token sent to any host but its own goes out inert.
- **Agentic exfiltration / excessive agency:** the adversary we model is the agent's own tool
  calls; the PreToolUse gate mediates them.

Honest boundary (also in `SECURITY.md`): Zenux is **not** a containment boundary against arbitrary
code running as the user. It raises the cost of casual and injection-driven leakage and creates an
audit trail; it does not make a compromised-as-you machine safe. We state this rather than let a
buyer discover it.

## What is proven now vs planned

The conformance report (`test/conformance.ts`) is the live source of truth for proven-now claims
(G1–G12), each tied to its sink. Planned, and deliberately not yet claimed as guarantees:

- Privilege separation so the vault/CA keys are not readable by the agent's own user account.
- Tamper-evident, off-machine audit (so the log survives a same-user compromise).
- In-turn redaction of tool *output* (blocked today by the PostToolUse hook API — the model sees
  a secret in output once).
- Node-native HTTP auto-resolution.

## Sources

- [Lakera PINT benchmark](https://www.lakera.ai/product-updates/lakera-pint-benchmark) · [dataset + notebook (GitHub)](https://github.com/lakeraai/pint-benchmark)
- [A Comparative Study of Software Secrets Reporting by Secret Detection Tools (arXiv 2307.00714)](https://arxiv.org/pdf/2307.00714) · [TruffleHog vs Gitleaks vs GitHub secret scanning (Secrails)](https://secrails.com/blog/trufflehog-vs-gitleaks-github-secret-scanning-guide)
- [AI red teaming & third-party validation (SentinelOne)](https://www.sentinelone.com/cybersecurity-101/data-and-ai/ai-red-teaming/)
- OWASP Top 10 for LLM Applications · MITRE ATLAS · NIST AI RMF
