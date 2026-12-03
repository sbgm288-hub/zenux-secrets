package main

// #380 — selective egress routing. Go twin of daemon/lib/egress-route.ts.
//
// ARCHITECTURE, stated up front because it is the thing most easily misread:
//
//	ROUTING IS NOT THE SECURITY BOUNDARY. #379 IS.
//
// The only question this file answers is "should this command receive the Zenux proxy
// environment?". A true does NOT mean the command is malicious, that a secret exists, or that
// anything should be blocked; a false does NOT mean the command is safe. Inspection and
// enforcement belong entirely to the proxy's egress scan. That separation is what makes a
// routing false negative degrade to "the behaviour before #380" rather than to a false sense of
// safety, and it is why a heuristic is acceptable here at all.
//
// The failure modes are asymmetric, deliberately:
//   - route something that turns out to be local -> one proxied request, no user-visible change
//   - fail to route something risky              -> the #379 boundary is never reached
//
// so an executable that cannot be resolved statically is routed.
//
// This must stay behaviourally identical to the TypeScript twin: a fix in one is not a fix in
// the other (#122). daemon/test/egress-route-parity.ts drives BOTH over one corpus and fails on
// any disagreement.
import (
	"os"
	"regexp"
	"strings"
)

var netAlways = map[string]bool{
	"curl": true, "wget": true, "http": true, "https": true, "httpie": true, "aria2c": true,
	"lwp-request": true, "lwp-download": true,
	"gh": true, "aws": true, "gcloud": true, "az": true, "doctl": true, "heroku": true,
	"vercel": true, "netlify": true, "wrangler": true,
}

// `npx <tool>` fetches only when the tool is not already installed, so resolve it the way npx
// does before paying a routed request for `npx tsc --noEmit`.
var packageRunners = map[string]bool{"npx": true, "pnpx": true, "bunx": true}

var runtimes = map[string]bool{
	"python": true, "python2": true, "python3": true, "node": true, "deno": true,
	"bun": true, "ruby": true, "perl": true, "php": true,
}

var netTokens = []string{
	"urllib", "requests", "httpx", "aiohttp", "http.client", "urlopen", "boto3", "smtplib", "ftplib",
	"fetch(", "require(\"http", "require('http", "node-fetch", "axios", "undici", "xmlhttprequest",
	"https.request", "http.request", "https.get", "http.get",
	// Ruby writes both Net::HTTP and require 'net/http'; matching only the :: form missed the
	// require, which is the far more common way it appears in a one-liner.
	"net::http", "net/http", "open-uri", "httparty", "lwp", "http::", "io::socket", "curl_init",
	"file_get_contents", "fsockopen", "curl_exec",
	"socket", "http://", "https://",
	// #463 - the bare client names. A script whose body is `exec /usr/bin/curl "$@"` names no
	// library and no URL, so every token above missed it: the wrapper was invisible to the file
	// inspection on BOTH the `bash wrapper.sh` path and the direct-execution path added below.
	// These four are unambiguous - nothing is called aria2c by accident - and the cost of the one
	// false positive they can cause (a script that merely mentions curl in a comment) is a single
	// proxied request, which is the trade this whole module is built around.
	"curl", "wget", "aria2c", "httpie",
}

var bySubcommand = map[string][]string{
	"git":       {"clone", "fetch", "pull", "push", "remote", "ls-remote", "submodule", "send-email"},
	"npm":       {"install", "i", "ci", "add", "publish", "audit", "update", "up", "outdated", "dedupe", "login", "adduser", "view", "search", "pack", "exec", "create", "link"},
	"yarn":      {"install", "add", "up", "upgrade", "publish", "audit", "dlx", "create"},
	"pnpm":      {"install", "i", "add", "update", "publish", "audit", "dlx", "create", "fetch"},
	"pip":       {"install", "download", "wheel", "search"},
	"pip3":      {"install", "download", "wheel", "search"},
	"cargo":     {"fetch", "publish", "install", "update", "add", "search", "login", "yank"},
	"go":        {"get", "install", "mod"},
	"kubectl":   {"get", "apply", "delete", "describe", "logs", "exec", "port-forward", "create", "patch", "rollout", "scale", "top", "cp", "attach", "proxy"},
	"terraform": {"init", "apply", "plan", "refresh", "providers", "import", "destroy"},
	"docker":    {"push", "pull", "login", "search"},
	"helm":      {"install", "upgrade", "repo", "pull", "search"},
	"brew":      {"install", "update", "upgrade", "fetch"},
	"apt":       {"update", "install", "upgrade"},
	"apt-get":   {"update", "install", "upgrade"},
}

type wrapper struct {
	valueFlags       []string
	skipFirstOperand bool
}

var wrappers = map[string]wrapper{
	"env":         {valueFlags: []string{"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}},
	"sudo":        {valueFlags: []string{"-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "-h", "--host", "-U", "-r", "--role", "-t", "--type"}},
	"command":     {valueFlags: nil},
	"exec":        {valueFlags: []string{"-a"}},
	"builtin":     {valueFlags: nil},
	"nohup":       {valueFlags: nil},
	"setsid":      {valueFlags: nil},
	"stdbuf":      {valueFlags: []string{"-i", "-o", "-e"}},
	"ionice":      {valueFlags: []string{"-c", "-n", "-p"}},
	"nice":        {valueFlags: []string{"-n", "--adjustment"}},
	"timeout":     {valueFlags: []string{"-s", "--signal", "-k", "--kill-after"}, skipFirstOperand: true},
	"xargs":       {valueFlags: []string{"-I", "-n", "-P", "-d", "-a", "-E", "-s"}},
	"watch":       {valueFlags: []string{"-n", "--interval"}},
	"proxychains": {valueFlags: []string{"-f"}},
}

var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "busybox": true}

const maxScriptBytes = 256 * 1024
const maxRouteDepth = 6

var assignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
var controlStartRe = regexp.MustCompile(`^\s*([;&|)]|&&|\|\|)`)

// RouteDecision mirrors the TypeScript interface.
type RouteDecision struct {
	Route  bool
	Reason string
}

func baseName(word string) string {
	w := strings.Trim(word, `'"`)
	if i := strings.LastIndex(w, "/"); i >= 0 {
		return w[i+1:]
	}
	return w
}

// Split into words, honouring quotes just enough to keep an argument together. Not a lexer.
func routeWords(text string) []string {
	out := []string{}
	cur := strings.Builder{}
	var quote rune
	for _, c := range text {
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteRune(c)
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func simpleCommands(text string) []string {
	out := []string{}
	cur := strings.Builder{}
	var quote rune
	depth := 0
	rs := []rune(text)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		if quote != 0 {
			cur.WriteRune(c)
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			cur.WriteRune(c)
			continue
		}
		if c == '(' {
			depth++
			cur.WriteRune(c)
			continue
		}
		if c == ')' {
			if depth > 0 {
				depth--
			}
			cur.WriteRune(c)
			continue
		}
		if depth == 0 && (c == ';' || c == '|' || c == '&' || c == '\n') {
			if strings.TrimSpace(cur.String()) != "" {
				out = append(out, cur.String())
			}
			cur.Reset()
			if (c == '|' || c == '&') && i+1 < len(rs) && rs[i+1] == c {
				i++
			}
			continue
		}
		cur.WriteRune(c)
	}
	if strings.TrimSpace(cur.String()) != "" {
		out = append(out, cur.String())
	}
	return out
}

func substitutions(text string) []string {
	out := []string{}
	rs := []rune(text)
	for i := 0; i < len(rs); i++ {
		if rs[i] == '$' && i+1 < len(rs) && rs[i+1] == '(' {
			depth, j := 1, i+2
			for j < len(rs) && depth > 0 {
				if rs[j] == '(' {
					depth++
				} else if rs[j] == ')' {
					depth--
				}
				j++
			}
			out = append(out, string(rs[i+2:j-1]))
			i = j - 1
		} else if rs[i] == '`' {
			end := -1
			for j := i + 1; j < len(rs); j++ {
				if rs[j] == '`' {
					end = j
					break
				}
			}
			if end == -1 {
				break
			}
			out = append(out, string(rs[i+1:end]))
			i = end
		}
	}
	return out
}

func looksNetworky(text string) bool {
	lower := strings.ToLower(text)
	for _, t := range netTokens {
		if strings.Contains(lower, t) {
			return true
		}
	}
	return false
}

func localBinExists(tool string) bool {
	st, err := os.Stat("node_modules/.bin/" + strings.Trim(tool, `'"`))
	return err == nil && st.Mode().IsRegular()
}

// Unreadable or oversized means unknown, and unknown routes.
func scriptLooksNetworky(path string) bool {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxScriptBytes {
		return true
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	return looksNetworky(string(b))
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func firstOperand(w []string) string {
	for _, a := range w[1:] {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

func decideSimple(cmd string, depth int) RouteDecision {
	w := routeWords(cmd)
	for len(w) > 0 && assignRe.MatchString(w[0]) {
		w = w[1:]
	}
	if len(w) == 0 {
		return RouteDecision{}
	}

	for guard := 0; len(w) > 0 && guard < 12; guard++ {
		wrap, ok := wrappers[baseName(w[0])]
		if !ok {
			break
		}
		i := 1
		for i < len(w) {
			a := w[i]
			if a == "--" {
				i++
				break
			}
			if contains(wrap.valueFlags, a) {
				i += 2
				continue
			}
			if strings.HasPrefix(a, "-") {
				i++
				continue
			}
			if assignRe.MatchString(a) {
				i++
				continue
			}
			break
		}
		if wrap.skipFirstOperand && i < len(w) && len(w[i]) > 0 && w[i][0] >= '0' && w[i][0] <= '9' {
			i++
		}
		w = w[i:]
		if len(w) == 0 {
			return RouteDecision{}
		}
	}

	raw := w[0]
	exe := baseName(raw)

	if strings.ContainsAny(raw, "$`") {
		short := raw
		if len(short) > 24 {
			short = short[:24]
		}
		return RouteDecision{true, "executable is a shell expansion (" + short + ") and cannot be resolved statically"}
	}

	if shells[exe] {
		if depth >= maxRouteDepth {
			return RouteDecision{true, "nested shell deeper than the inspection budget"}
		}
		for i, a := range w {
			if a == "-c" {
				// The -c argument is missing because it WAS a command substitution and the
				// caller stripped it: bash -c "$(… | base64 -d)". The program is built at
				// runtime and cannot be read, so this is the same unresolvable case as $X.
				// Blank, not merely absent: stripping "$(…)" leaves the quoted whitespace.
				if i+1 >= len(w) || strings.TrimSpace(w[i+1]) == "" {
					return RouteDecision{true, exe + " -c program is built at runtime and cannot be resolved statically"}
				}
				inner := decideRoute(w[i+1], depth+1)
				if inner.Route {
					return RouteDecision{true, exe + " -c: " + inner.Reason}
				}
				return RouteDecision{}
			}
		}
		if op := firstOperand(w); op != "" {
			if scriptLooksNetworky(op) {
				return RouteDecision{true, exe + " runs " + op + ", which reads as network-capable"}
			}
			return RouteDecision{}
		}
		return RouteDecision{}
	}

	if exe == "eval" {
		return RouteDecision{true, "eval builds its command at runtime and cannot be resolved statically"}
	}

	if netAlways[exe] {
		return RouteDecision{true, exe + " is an outbound network client"}
	}

	if packageRunners[exe] {
		tool := firstOperand(w)
		if tool != "" && localBinExists(tool) {
			return RouteDecision{}
		}
		return RouteDecision{true, strings.TrimSpace(exe + " " + tool + " may fetch a package before running it")}
	}

	if verbs, ok := bySubcommand[exe]; ok {
		if v := firstOperand(w); v != "" && contains(verbs, v) {
			return RouteDecision{true, exe + " " + v + " contacts the network"}
		}
		return RouteDecision{}
	}

	if runtimes[exe] {
		for i, a := range w {
			if (a == "-c" || a == "-e" || a == "--eval" || a == "--print") && i+1 < len(w) {
				if looksNetworky(w[i+1]) {
					return RouteDecision{true, exe + " inline source references the network"}
				}
				return RouteDecision{}
			}
		}
		if script := firstOperand(w); script != "" {
			if scriptLooksNetworky(script) {
				return RouteDecision{true, exe + " runs " + script + ", which reads as network-capable"}
			}
			return RouteDecision{}
		}
		return RouteDecision{true, exe + " reads its program from stdin and cannot be inspected"}
	}

	// #463 - a file executed DIRECTLY is inspected exactly as `bash <file>` inspects it.
	//
	// `bash x.sh` read the script and routed on what it found. `./x.sh` - the same bytes, run the
	// way anyone actually runs them - fell through to this final no-route and was never inspected
	// at all. Measured: write a curl into a file, chmod +x, execute it, and the credential reached
	// its destination; put `bash` in front of the identical line and it was refused. The asymmetry
	// was the defect, not the heuristic, so the fix routes the same predicate through both doors
	// rather than inventing a second one. Unreadable, oversized and compiled files already resolve
	// to "cannot be determined statically", which is the case the header promises to route - and it
	// is what catches a renamed copy of curl.
	//
	// Scoped to an executable written as a PATH, because the separator is what distinguishes an
	// ad-hoc program in the working tree from a system command name. Bare names keep today's
	// answer, so `ls`, `make build` and `jq` stay off the proxy: resolving those through PATH would
	// make routing depend on which tools a given machine happens to have installed, and the corpus
	// in egress-route-parity.ts is meant to be a specification, not a description of one laptop.
	//
	// Residual, stated rather than hidden: a shim invoked by BARE name (`fetchit ...`, found via a
	// poisoned PATH) is still not routed. Per the header, a routing miss degrades to "unmediated,
	// as before" - never to a false pass.
	//
	// Keep byte-for-byte in step with lib/egress-route.ts; egress-route-parity.ts fails otherwise.
	if strings.Contains(raw, "/") {
		if scriptLooksNetworky(raw) {
			return RouteDecision{true, raw + " is executed directly and reads as network-capable"}
		}
		return RouteDecision{}
	}

	return RouteDecision{}
}

var substStripRe = regexp.MustCompile("\\$\\([^)]*\\)|`[^`]*`")
var subshellRe = regexp.MustCompile(`\(([\s\S]*)\)`)
var groupRe = regexp.MustCompile(`\{([\s\S]*)\}`)

func decideRoute(command string, depth int) RouteDecision {
	if depth > maxRouteDepth {
		return RouteDecision{true, "command nested deeper than the inspection budget"}
	}

	// Brace and paren groups are examined against the WHOLE command first. `f(){ curl …; }; f`
	// splits on the `;` inside the body, so by the time the segments exist the group is in
	// pieces and its first word is the function name, which says nothing.
	if depth < maxRouteDepth {
		for _, re := range []*regexp.Regexp{groupRe, subshellRe} {
			if m := re.FindStringSubmatch(command); m != nil && strings.TrimSpace(m[1]) != "" && m[1] != command {
				if inner := decideRoute(m[1], depth+1); inner.Route {
					return RouteDecision{true, "group: " + inner.Reason}
				}
			}
		}
	}

	for _, seg := range simpleCommands(command) {
		stripped := substStripRe.ReplaceAllString(seg, " ")
		if d := decideSimple(stripped, depth); d.Route {
			return d
		}
		for _, s := range substitutions(seg) {
			if inner := decideRoute(s, depth+1); inner.Route {
				return RouteDecision{true, "command substitution: " + inner.Reason}
			}
		}
		if m := subshellRe.FindStringSubmatch(seg); m != nil && m[1] != "" && m[1] != seg {
			if inner := decideRoute(m[1], depth+1); inner.Route {
				return RouteDecision{true, "subshell: " + inner.Reason}
			}
		}
		// A brace group is the body of f(){ … } and of { …; } — the command lives inside it and
		// the segment's own first word is the function name, which says nothing.
		if m := groupRe.FindStringSubmatch(seg); m != nil && m[1] != "" && m[1] != seg {
			if inner := decideRoute(m[1], depth+1); inner.Route {
				return RouteDecision{true, "group: " + inner.Reason}
			}
		}
	}
	return RouteDecision{}
}

// ShouldRouteThroughZenux is the public name, phrased as the question it answers.
func ShouldRouteThroughZenux(command string) RouteDecision {
	return decideRoute(command, 0)
}
