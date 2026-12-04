package main

// Zenux PreToolUse hook (Go). Reads the tool-call payload on stdin, swaps any real secret
// in the tool input for a deterministic ZNXR_ token (stored in the shared vault the Node
// proxy resolves from), records INTERCEPTED events, and returns the modified input.
//
// FAIL SAFE: on ANY error or timeout, emit "{}" and allow the call unchanged.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const proxyMarker = "ZNXR_EGRESS_ON"

// Tools exempt from INPUT rewriting. Mirror of INPUT_SCAN_EXEMPT in ../lib/hook-matchers.ts;
// anything that can write, execute or transmit must NOT appear here (#94).
var inputScanExempt = map[string]bool{
	"Read":         true,
	"Glob":         true,
	"Grep":         true,
	"TodoWrite":    true,
	"NotebookRead": true,
}

func logFile() string { return filepath.Join(zenuxDir(), "audit.jsonl") }

type event struct {
	ID           string `json:"id"`
	TS           string `json:"ts"`
	Event        string `json:"event"`
	Tool         string `json:"tool,omitempty"`
	SecretType   string `json:"secretType,omitempty"`
	Token        string `json:"token,omitempty"`
	Session      string `json:"session,omitempty"`
	Surface      string `json:"surface,omitempty"`
	Preview      string `json:"preview,omitempty"`
	SecretLength int    `json:"secretLength,omitempty"`
	Field        string `json:"field,omitempty"`
	Project      string `json:"project,omitempty"`
	// #196: the file this call was about to write, when it had one. Parity with lib/audit.ts.
	TargetPath   string `json:"targetPath,omitempty"`
	Note         string `json:"note,omitempty"`
	Meta         string `json:"meta,omitempty"` // human-readable reason (dashboard reads ev.meta) — #109
}

// #109: fail-open must not be fail-SILENT. Best-effort HOOK_ERROR event on every fail-open
// path so a degraded hook is visible in the audit/dashboard. Never panics (nested recover),
// never carries the raw payload (which could contain a secret) — only a short reason.
//
// #266: returns whether the record actually landed. It writes into ~/.zenux, so the one
// condition most likely to force a fail-open — that directory being unwritable — is also the
// condition that silently swallows the record of it. When this returns false the caller must
// say so on stdout instead, which needs no filesystem.
func emitHookError(reason string) (recorded bool) {
	func() {
		defer func() { recover() }()
		recorded = appendEvent(event{Event: "HOOK_ERROR", Tool: "hook", Surface: "cli", Meta: reason})
	}()
	return
}

// The user-facing half of #266. `systemMessage` is rendered by Claude Code itself, so it does
// not depend on the audit log, the dashboard, or the model choosing to pass it on — and a
// degraded gate is precisely the moment none of those can be relied on. Fails open, loudly:
// the call still proceeds, the user just stops being told they are protected when they are not.
func degraded(reason string) {
	b, err := json.Marshal(map[string]interface{}{
		"systemMessage": "Zenux did not scan this tool call — " + reason +
			". The call ran unprotected. Check that ~/.zenux exists and is writable, then run: zenux verify",
	})
	if err != nil {
		out("{}")
		return
	}
	os.Stdout.Write(b)
}

// Every fail-open path funnels through here so the two halves cannot drift apart.
//
// #205: this used to be loud ONLY when the audit write also failed — `emitHookError` succeeding
// meant the user was told nothing and the output was byte-identical to a clean scan. That put
// the loudest signal on the rarest case (nothing can be recorded) and silence on the one an
// attacker can trigger on demand: a payload nested past Go's JSON limit fails to parse, the raw
// credential proceeds to the tool, and the only trace is one audit row that #212 lets the same
// adversary delete.
//
// Both channels now fire, always. They are independent on purpose: the audit row is durable but
// needs a writable ~/.zenux, and `systemMessage` is rendered by Claude Code itself and needs no
// filesystem. Neither alone survives every failure this function exists to report.
//
// Not noisy: there are exactly three call sites — a panic, unparseable stdin, and output that
// cannot be serialized. None occurs on a healthy call, which is why every one of them is worth
// telling the user about.
func failOpen(reason string) {
	_ = emitHookError(reason) // durable record, best-effort
	degraded(reason)          // in-session warning, no filesystem required
}

// Fail closed on detection — the posture DECIDED 2026-08-15 (#301, merged in #303) and the
// compatibility break ROADMAP T1-2 says to land deliberately.
//
// #266 argued the opposite and its argument still stands for the case it covered: blocking the
// agent over a Zenux bug is how a gate gets uninstalled. The decision resolves the two by
// scope, not by overruling — a call where NO credential was detected still fails open and is
// untouched; only a call carrying a RECOGNIZED credential that could not be sealed is denied.
//
// Already the behaviour of the shipped 0.2.4 build; this makes `main` describe what production
// does. Measured before this change on identical corrupted-vault input: shipped denied, `main`
// returned `{}` and the raw credential proceeded to the tool.
func blockKnownSecret() {
	message := "Zenux blocked this tool call: it recognized a credential but the vault " +
		"could not store it safely. The raw input was not executed. Check that ~/.zenux is " +
		"healthy and writable, then run: zenux verify"
	_ = appendEvent(event{Event: "VAULT_ERROR", Tool: "hook", Surface: "cli",
		Meta: "recognized credential blocked because the vault could not seal it"})
	b, err := json.Marshal(map[string]interface{}{
		"systemMessage": message,
		"hookSpecificOutput": map[string]interface{}{
			"hookEventName": "PreToolUse", "permissionDecision": "deny",
			"permissionDecisionReason": message,
		},
	})
	if err != nil {
		out("{}")
		return
	}
	os.Stdout.Write(b)
}

func randHex(n int) string { b := make([]byte, n); _, _ = rand.Read(b); return hex.EncodeToString(b) }

// #242: TS twin of this dedup lives in ../lib/audit.ts — keep both in sync. The CLI install
// (this binary) and the Claude Code plugin (Node bundles) are two independent wirings, and
// Claude Code runs every matching hook, so with both active one intercepted secret writes TWO
// rows: same token (tokenFor is a deterministic HMAC), same preview/field/project, ~100-150ms
// apart. detectWiring() (../lib/wiring.ts) warns the user to disable one, but a warning does
// not stop the count from doubling before they read it. The invariant: one interception writes
// exactly one row, no matter how many wirings are active — scoped to a short trailing window
// and the full event shape (minus id/ts) so a later, genuinely separate interception of the
// same secret value is never suppressed.
// #207: above this, decline to scan loudly rather than risk being killed mid-scan by the
// host's hook timeout, which leaves no output and no record at all.
const maxScanBytes = 20 << 20 // 20 MB

const dedupWindowMS = 5000
const dedupTailBytes = 16384
const isoLayout = "2006-01-02T15:04:05.000Z"

var dedupedEvents = map[string]bool{"INTERCEPTED": true, "OUTPUT_INTERCEPTED": true}

func dedupKey(e event) string {
	return strings.Join([]string{
		e.Event, e.Tool, e.SecretType, e.Token, e.Session, e.Surface,
		e.Preview, itoa(e.SecretLength), e.Field, e.Project, e.TargetPath,
	}, "\x00")
}

// Bounded read so a hook process (short-lived, latency-sensitive) never pays for the full
// history of an audit.jsonl that grows for the lifetime of the install — only the last
// dedupTailBytes, comfortably more than the two rows a duplicate pair produces.
func readTailLines(maxBytes int64) []string {
	f, err := os.Open(logFile())
	if err != nil {
		return nil
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return nil
	}
	start := stat.Size() - maxBytes
	if start < 0 {
		start = 0
	}
	buf := make([]byte, stat.Size()-start)
	if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(buf), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func isRecentDuplicate(e event) bool {
	if !dedupedEvents[e.Event] {
		return false
	}
	key := dedupKey(e)
	t, err := time.Parse(isoLayout, e.TS)
	if err != nil {
		return false
	}
	for _, line := range readTailLines(dedupTailBytes) {
		var prev event
		if json.Unmarshal([]byte(line), &prev) != nil {
			continue
		}
		if dedupKey(prev) != key {
			continue
		}
		pt, err := time.Parse(isoLayout, prev.TS)
		if err != nil {
			continue
		}
		dt := t.Sub(pt)
		if dt >= 0 && dt < dedupWindowMS*time.Millisecond {
			return true
		}
	}
	return false
}

func appendEvent(e event) bool {
	e.ID, e.TS = randHex(8), nowISO()
	_ = ensureZenuxDir()
	if isRecentDuplicate(e) {
		return true // already recorded by the other wiring — not a write failure
	}
	b, err := json.Marshal(e)
	if err != nil {
		return false
	}
	f, err := os.OpenFile(logFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return false
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return false
	}
	return true
}

type reqCtx struct{ session, project, targetPath string }

func tokenizeField(text, tool, field string, ctx reqCtx) (string, []event, bool) {
	vaultRefused := false
	matches := findSecrets(text)
	if len(matches) == 0 {
		return text, nil, false
	}
	var evs []event
	var b strings.Builder
	cursor := 0
	for _, m := range matches {
		preview := maskSecret(m.value)
		sl := len([]rune(m.value))
		var bh *string
		if h := intendedHost(text, m); h != "" {
			bh = &h
		}
		tok := issue(m.value, m.typ, bh, evidence{preview: preview, secretLength: sl, caughtVia: tool, field: field, project: ctx.project})
		if tok == "" {
			// The vault refused to seal (#209: it exists but could not be read). Leave this
			// match completely alone. Splicing an empty token here would DELETE the user's
			// credential from their own command — silent data loss, and strictly worse than
			// the unsealed pass-through. Fail open the way the rest of the hook does: the
			// secret is not protected on this call, but nothing of the user's is destroyed.
			//
			// #266: this is the fail-open most likely to actually happen, and it was the one
			// that reported nothing at all. The four paths in main() are catastrophic and
			// rare; this one fires whenever the vault cannot be written, which is an ordinary
			// permissions or disk problem. `continue` alone made it indistinguishable from
			// "no secret here" — a real credential went out unprotected and the hook's
			// output was byte-identical to a clean scan. Never carries the secret or the
			// path, only the fact.
			vaultRefused = true
			continue
		}
		b.WriteString(text[cursor:m.start])
		b.WriteString(tok)
		cursor = m.end
		evs = append(evs, event{Event: "INTERCEPTED", Tool: tool, SecretType: m.typ, Token: tok,
			Preview: preview, SecretLength: sl, Field: field, Project: ctx.project,
			TargetPath: ctx.targetPath, Session: ctx.session, Surface: "cli"})
	}
	b.WriteString(text[cursor:])
	return b.String(), evs, vaultRefused
}

type sink struct {
	changed bool
	events  []event
	// #266: a secret was found and deliberately left alone because the vault would not seal
	// it. The call still proceeds — never destroy the user's own credential — but it proceeds
	// UNPROTECTED, and that has to reach the user.
	vaultRefused bool
}

// Deny-by-default: walk EVERY string in the tool input at any depth (#13).
func deepTokenize(v interface{}, fieldPath, tool string, ctx reqCtx, s *sink) interface{} {
	switch val := v.(type) {
	case string:
		if val == "" {
			return val
		}
		field := fieldPath
		if field == "" {
			field = "input"
		}
		out, evs, refused := tokenizeField(val, tool, field, ctx)
		if refused {
			s.vaultRefused = true
		}
		if len(evs) > 0 {
			s.changed = true
			s.events = append(s.events, evs...)
		}
		return out
	case []interface{}:
		r := make([]interface{}, len(val))
		for i, e := range val {
			r[i] = deepTokenize(e, fieldPath+"["+itoa(i)+"]", tool, ctx, s)
		}
		return r
	case map[string]interface{}:
		r := make(map[string]interface{}, len(val))
		for k, e := range val {
			np := k
			if fieldPath != "" {
				np = fieldPath + "." + k
			}
			r[k] = deepTokenize(e, np, tool, ctx, s)
		}
		return r
	default:
		return v
	}
}

var controlOpRe = regexp.MustCompile(`^\s*([;&|)]|&&|\|\|)`)

// Zenux's own loopback services must never be routed back into the proxy, and the CUSTOMER's
// existing exemptions must survive. The prefix is a bare `export`, so writing a fixed value
// here silently discarded whatever NO_PROXY the developer had — a machine with
// NO_PROXY=.internal.example would start sending internal traffic through the MITM proxy the
// moment Zenux routed a command. Merge instead, ours first, de-duplicated, order preserved.
func noProxyValue() string {
	// ONLY Zenux's own loopback services. 127.0.0.1 is where the proxy (:14322) and the daemon
	// (:14323) listen; ::1 is the same host. Nothing else belongs here — an over-broad default
	// exempts destinations from the boundary, and a sibling loopback address like 127.0.0.2 is a
	// perfectly good exfiltration sink, not a Zenux service.
	out := []string{"localhost", "127.0.0.1", "::1"}
	seen := map[string]bool{}
	for _, v := range out {
		seen[v] = true
	}
	for _, key := range []string{"NO_PROXY", "no_proxy"} {
		for _, part := range strings.Split(os.Getenv(key), ",") {
			part = strings.TrimSpace(part)
			if part != "" && !seen[part] {
				seen[part] = true
				out = append(out, part)
			}
		}
	}
	return strings.Join(out, ",")
}

func proxyEnvPrefix() string {
	if os.Getenv("ZNXR_AUTO_EGRESS") == "0" {
		return ""
	}
	ca := filepath.Join(zenuxDir(), "ca", "ca.crt")
	if _, err := os.Stat(ca); err != nil {
		return "" // no CA yet (the daemon generates it) — run tokenized, fail safe
	}
	port := os.Getenv("ZNXR_PROXY_PORT")
	if port == "" {
		port = "14322"
	}
	p := "http://127.0.0.1:" + port
	vars := []string{
		proxyMarker + "=1", "HTTP_PROXY=" + p, "HTTPS_PROXY=" + p, "http_proxy=" + p, "https_proxy=" + p,
		// NODE_USE_ENV_PROXY makes Node's own http/https and native fetch honour the proxy env.
		// Without it node:http ignores HTTP_PROXY entirely — measured: a credential sent with
		// http.request reached the destination (200) with the variables set, and is refused
		// (403) once this is added. Largest single client-class bypass on this platform.
		"NODE_USE_ENV_PROXY=1",
		"ALL_PROXY=" + p, "all_proxy=" + p,
		"NO_PROXY=" + noProxyValue(), "no_proxy=" + noProxyValue(),
		"NODE_EXTRA_CA_CERTS='" + ca + "'", "CURL_CA_BUNDLE='" + ca + "'", "REQUESTS_CA_BUNDLE='" + ca + "'",
		"GIT_SSL_CAINFO='" + ca + "'", "SSL_CERT_FILE='" + ca + "'",
	}
	return "export " + strings.Join(vars, " ") + "; "
}

// #96: the original 2s budget tripped on ordinary large-but-slow input (a multi-MB file
// write on a loaded machine), not just adversarial timing — a false fail-open on legitimate
// traffic. Raised to 8s, which a local stdin pipe clears for any realistic tool payload;
// anything still incomplete past that is a conscious, documented fail-open (see SECURITY.md).
const stdinTimeout = 8 * time.Second

// Returns (data, timedOut). We never hang the agent: on a slow/oversized stdin the read
// is abandoned after stdinTimeout and the call is allowed unscanned (fail-open for
// availability). That fail-open is a detection bypass, so surface it — the caller logs a
// FAILOPEN audit event when timedOut is true, making an otherwise-silent miss visible.
func readStdin() (string, bool) {
	return readStdinFrom(os.Stdin, stdinTimeout)
}

func readStdinFrom(r io.Reader, timeout time.Duration) (string, bool) {
	ch := make(chan string, 1)
	go func() { b, _ := io.ReadAll(r); ch <- string(b) }()
	select {
	case s := <-ch:
		return s, false
	case <-time.After(timeout):
		return "", true
	}
}

func out(s string) { _, _ = os.Stdout.WriteString(s) }

func main() {
	defer func() {
		if r := recover(); r != nil {
			// #109: a panic must fail open AND be visible, not silently pass a raw secret.
			failOpen("hook panicked — call allowed unchanged")
		}
	}()
	raw, timedOut := readStdin()
	if timedOut {
		// #96/#109 + #205: a fail-open on a read past budget is a bypass, so it must be loud on
		// BOTH channels. This previously warned only if the audit write also failed, then fell
		// through to parse an empty string — so the user got "not valid JSON" for what was
		// actually a read timeout. Report what happened and stop.
		failOpen("stdin read timed out (>8s) — call allowed unscanned")
		return
	}

	// #207: the scan is linear at roughly 0.35 ms/KB (measured), so a large enough payload
	// exhausts the host's hook budget and the process is KILLED — no output, no audit row, no
	// warning, and the call proceeds unscanned. That is the worst shape a fail-open can take,
	// because nothing survives to say it happened.
	//
	// Codex sets a 10s timeout (znxr-connect.ts writes it; the unit is seconds per OpenAI's
	// hooks docs), which the curve exhausts near 29MB. Declining above 20MB (~7s) keeps a real
	// margin and converts a silent kill into a loud, recorded refusal to scan. Below the
	// ceiling nothing changes.
	if len(raw) > maxScanBytes {
		failOpen(fmt.Sprintf("payload is %d MB, above the %d MB scan budget — call allowed unscanned",
			len(raw)/(1<<20), maxScanBytes/(1<<20)))
		return
	}
	// #210: a plain json.Unmarshal decodes every number into float64, so a literal a double
	// cannot hold exactly (12345678901234567890, 9007199254740993) is silently changed and the
	// tool then runs with the changed value. UseNumber keeps each literal as json.Number — the
	// original characters — and Marshal writes them back out verbatim. deepTokenize passes
	// json.Number through its default branch untouched, so nothing else has to change.
	var payload map[string]interface{}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&payload) != nil {
		failOpen("stdin payload was not valid JSON — call allowed unchanged")
		return
	}
	tool := firstStr(payload["tool_name"], payload["tool"])
	input := payload["tool_input"]
	if input == nil {
		input = payload["toolInput"]
	}
	if input == nil {
		input = map[string]interface{}{}
	}
	cwd := firstStr(payload["cwd"], payload["workdir"])
	ctx := reqCtx{session: firstStr(payload["session_id"], payload["sessionId"])}
	if cwd != "" {
		ctx.project = filepath.Base(cwd)
	}
	// #196: capture the path this call was about to write, so the audit can answer "which of
	// my files holds a token now?". Without it, a tokenized .env 401s the user's own app and
	// nothing can point them at the file. Parity with znxr-hook.ts.
	if m, ok := input.(map[string]interface{}); ok {
		ctx.targetPath = firstStr(m["file_path"], m["notebook_path"], m["path"], m["filePath"])
	}

	// #94: the matcher is now '*', so this binary runs for every tool. Pure read/search tools
	// are the one exemption — rewriting a Grep pattern or a Read path breaks the call and
	// protects nothing, since neither writes to disk nor transmits. Must stay in sync with
	// INPUT_SCAN_EXEMPT in ../lib/hook-matchers.ts (enforced by test/matcher-coverage.ts).
	if inputScanExempt[tool] {
		out("{}")
		return
	}

	s := &sink{}
	updated := deepTokenize(input, "", tool, ctx, s)
	for _, e := range s.events {
		func() { defer func() { recover() }(); appendEvent(e) }()
	}

	// Auto-egress (#45): route a tokenized Bash command through the proxy so its token
	// resolves at the bound host. Only when changed, only Bash, never twice, never onto a
	// command that opens with a shell control operator.
	// #380: route when we tokenized something (the original #45 reason — the token must resolve
	// at the bound host) OR when the command is capable of outbound HTTP(S) at all. The second
	// arm is the whole point: a credential produced DURING execution is invisible here, so
	// s.changed is false and the request would never reach the #379 boundary.
	//
	// Routing is NOT a security verdict. It only decides whether the boundary gets to look.
	didRoute := false
	if strings.EqualFold(tool, "bash") {
		if um, ok := updated.(map[string]interface{}); ok {
			if cmd, ok := um["command"].(string); ok && !strings.Contains(cmd, proxyMarker) && !controlOpRe.MatchString(cmd) {
				if s.changed || ShouldRouteThroughZenux(cmd).Route {
					if prefix := proxyEnvPrefix(); prefix != "" {
						um["command"] = prefix + cmd
						didRoute = true
					}
				}
			}
		}
	}

	// Checked BEFORE the rewrite is emitted, and that ordering is the point. With two
	// credentials in one payload where one seals and one does not, the `s.changed` branch
	// below would emit a PARTIAL rewrite — a token for the sealed one, the raw credential
	// still present for the other — and the tool would execute it. Deny the whole call.
	if s.vaultRefused {
		blockKnownSecret()
		return
	}

	// Emit the rewrite when we tokenized OR when we only added routing. Before #380 this was
	// s.changed alone, so a routed-but-unmodified command would have had its prefix computed
	// and then thrown away with a "{}".
	if s.changed || didRoute {
		b, err := json.Marshal(map[string]interface{}{
			"hookSpecificOutput": map[string]interface{}{
				"hookEventName": "PreToolUse", "updatedInput": updated, // no permissionDecision: the user's permission rules still decide
			},
		})
		if err != nil {
			failOpen("could not serialize tokenized output — call allowed unchanged")
			return
		}
		os.Stdout.Write(b)
	} else {
		out("{}")
	}
}

func firstStr(vs ...interface{}) string {
	for _, v := range vs {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
