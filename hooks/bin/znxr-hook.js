"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __esm = (fn, res) => function __init() {
  return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
};
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key2 of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key2) && key2 !== except)
        __defProp(to, key2, { get: () => from[key2], enumerable: !(desc = __getOwnPropDesc(from, key2)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// daemon/lib/egress-route.ts
var egress_route_exports = {};
__export(egress_route_exports, {
  decide: () => decide,
  shouldRouteThroughZenux: () => shouldRouteThroughZenux
});
function basename2(word) {
  const unquoted = word.replace(/^['"]|['"]$/g, "");
  const slash = unquoted.lastIndexOf("/");
  return slash === -1 ? unquoted : unquoted.slice(slash + 1);
}
function words(text) {
  const out = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === quote) quote = null;
      else cur += c;
      continue;
    }
    if (c === '"' || c === "'") {
      quote = c;
      continue;
    }
    if (/\s/.test(c)) {
      if (cur) {
        out.push(cur);
        cur = "";
      }
      continue;
    }
    cur += c;
  }
  if (cur) out.push(cur);
  return out;
}
function simpleCommands(text) {
  const out = [];
  let cur = "";
  let quote = null;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      cur += c;
      if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'") {
      quote = c;
      cur += c;
      continue;
    }
    if (c === "(") {
      depth++;
      cur += c;
      continue;
    }
    if (c === ")") {
      depth = Math.max(0, depth - 1);
      cur += c;
      continue;
    }
    if (depth === 0 && (c === ";" || c === "|" || c === "&" || c === "\n")) {
      if (cur.trim()) out.push(cur);
      cur = "";
      if ((c === "|" || c === "&") && text[i + 1] === c) i++;
      continue;
    }
    cur += c;
  }
  if (cur.trim()) out.push(cur);
  return out;
}
function substitutions(text) {
  const out = [];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "$" && text[i + 1] === "(") {
      let depth = 1, j2 = i + 2;
      while (j2 < text.length && depth > 0) {
        if (text[j2] === "(") depth++;
        else if (text[j2] === ")") depth--;
        j2++;
      }
      out.push(text.slice(i + 2, j2 - 1));
      i = j2 - 1;
    } else if (text[i] === "`") {
      const end = text.indexOf("`", i + 1);
      if (end === -1) break;
      out.push(text.slice(i + 1, end));
      i = end;
    }
  }
  return out;
}
function looksNetworky(text) {
  const lower = text.toLowerCase();
  return NET_TOKENS.some((t) => lower.includes(t));
}
function localBinExists(tool) {
  try {
    return fs4.statSync(`node_modules/.bin/${tool.replace(/^['"]|['"]$/g, "")}`).isFile();
  } catch {
    return false;
  }
}
function scriptLooksNetworky(pathArg) {
  try {
    const st = fs4.statSync(pathArg);
    if (!st.isFile() || st.size > MAX_SCRIPT_BYTES) return true;
    return looksNetworky(fs4.readFileSync(pathArg, "utf8"));
  } catch {
    return true;
  }
}
function decideSimple(cmd, depth) {
  let w = words(cmd);
  while (w.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(w[0])) w = w.slice(1);
  if (!w.length) return { route: false, reason: "" };
  let guard = 0;
  while (w.length && guard++ < 12) {
    const wrap = WRAPPERS[basename2(w[0])];
    if (!wrap) break;
    let i = 1;
    while (i < w.length) {
      const a = w[i];
      if (a === "--") {
        i++;
        break;
      }
      if (wrap.valueFlags.includes(a)) {
        i += 2;
        continue;
      }
      if (a.startsWith("-")) {
        i++;
        continue;
      }
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(a)) {
        i++;
        continue;
      }
      break;
    }
    if (wrap.skipFirstOperand && i < w.length && /^[0-9]/.test(w[i])) i++;
    w = w.slice(i);
    if (!w.length) return { route: false, reason: "" };
  }
  const raw = w[0];
  const exe = basename2(raw);
  if (/[$`]/.test(raw)) {
    return { route: true, reason: `executable is a shell expansion (${raw.slice(0, 24)}) and cannot be resolved statically` };
  }
  if (SHELLS.has(exe)) {
    if (depth >= MAX_DEPTH) return { route: true, reason: "nested shell deeper than the inspection budget" };
    const ci = w.findIndex((a) => a === "-c");
    if (ci !== -1) {
      if (!w[ci + 1] || !w[ci + 1].trim()) {
        return { route: true, reason: `${exe} -c program is built at runtime and cannot be resolved statically` };
      }
      const inner = decide(w[ci + 1], depth + 1);
      return inner.route ? { route: true, reason: `${exe} -c: ${inner.reason}` } : { route: false, reason: "" };
    }
    const operand = w.slice(1).find((a) => !a.startsWith("-"));
    if (operand) {
      return scriptLooksNetworky(operand) ? { route: true, reason: `${exe} runs ${operand}, which reads as network-capable` } : { route: false, reason: "" };
    }
    return { route: false, reason: "" };
  }
  if (exe === "eval") return { route: true, reason: "eval builds its command at runtime and cannot be resolved statically" };
  if (NET_ALWAYS.has(exe)) return { route: true, reason: `${exe} is an outbound network client` };
  if (PACKAGE_RUNNERS.has(exe)) {
    const tool = w.slice(1).find((a) => !a.startsWith("-"));
    if (tool && localBinExists(tool)) return { route: false, reason: "" };
    return { route: true, reason: `${exe} ${tool || ""} may fetch a package before running it`.trim() };
  }
  const verbs = BY_SUBCOMMAND[exe];
  if (verbs) {
    const verb = w.slice(1).find((a) => !a.startsWith("-"));
    return verb && verbs.includes(verb) ? { route: true, reason: `${exe} ${verb} contacts the network` } : { route: false, reason: "" };
  }
  if (RUNTIMES.has(exe)) {
    const inline = w.findIndex((a) => a === "-c" || a === "-e" || a === "--eval" || a === "--print");
    if (inline !== -1 && w[inline + 1]) {
      return looksNetworky(w[inline + 1]) ? { route: true, reason: `${exe} inline source references the network` } : { route: false, reason: "" };
    }
    const script = w.slice(1).find((a) => !a.startsWith("-"));
    if (script) {
      return scriptLooksNetworky(script) ? { route: true, reason: `${exe} runs ${script}, which reads as network-capable` } : { route: false, reason: "" };
    }
    return { route: true, reason: `${exe} reads its program from stdin and cannot be inspected` };
  }
  if (raw.includes("/")) {
    return scriptLooksNetworky(raw) ? { route: true, reason: `${raw} is executed directly and reads as network-capable` } : { route: false, reason: "" };
  }
  return { route: false, reason: "" };
}
function decide(command, depth = 0) {
  if (depth > MAX_DEPTH) return { route: true, reason: "command nested deeper than the inspection budget" };
  if (depth < MAX_DEPTH) {
    for (const re of [/\{([^]*)\}/, /\(([^]*)\)/]) {
      const m = command.match(re);
      if (m && m[1] && m[1].trim() && m[1] !== command) {
        const inner = decide(m[1], depth + 1);
        if (inner.route) return { route: true, reason: `group: ${inner.reason}` };
      }
    }
  }
  for (const seg of simpleCommands(command)) {
    const stripped = seg.replace(/\$\([^]*?\)/g, " ").replace(/`[^`]*`/g, " ");
    const d = decideSimple(stripped, depth);
    if (d.route) return d;
    for (const s of substitutions(seg)) {
      const inner = decide(s, depth + 1);
      if (inner.route) return { route: true, reason: `command substitution: ${inner.reason}` };
    }
    const sub = seg.match(/\(([^]*)\)/);
    if (sub && sub[1] && sub[1] !== seg) {
      const inner = decide(sub[1], depth + 1);
      if (inner.route) return { route: true, reason: `subshell: ${inner.reason}` };
    }
    const grp = seg.match(/\{([^]*)\}/);
    if (grp && grp[1] && grp[1] !== seg) {
      const inner = decide(grp[1], depth + 1);
      if (inner.route) return { route: true, reason: `group: ${inner.reason}` };
    }
  }
  return { route: false, reason: "" };
}
function shouldRouteThroughZenux(command) {
  try {
    return decide(command, 0);
  } catch {
    return { route: true, reason: "routing predicate faulted; routing so the egress boundary still applies" };
  }
}
var fs4, NET_ALWAYS, PACKAGE_RUNNERS, RUNTIMES, NET_TOKENS, BY_SUBCOMMAND, WRAPPERS, SHELLS, MAX_SCRIPT_BYTES, MAX_DEPTH;
var init_egress_route = __esm({
  "daemon/lib/egress-route.ts"() {
    "use strict";
    fs4 = __toESM(require("fs"));
    NET_ALWAYS = /* @__PURE__ */ new Set([
      "curl",
      "wget",
      "http",
      "https",
      "httpie",
      "aria2c",
      "lwp-request",
      "lwp-download",
      "gh",
      "aws",
      "gcloud",
      "az",
      "doctl",
      "heroku",
      "vercel",
      "netlify",
      "wrangler"
    ]);
    PACKAGE_RUNNERS = /* @__PURE__ */ new Set(["npx", "pnpx", "bunx", "yarn dlx", "pnpm dlx"]);
    RUNTIMES = /* @__PURE__ */ new Set(["python", "python2", "python3", "node", "deno", "bun", "ruby", "perl", "php"]);
    NET_TOKENS = [
      "urllib",
      "requests",
      "httpx",
      "aiohttp",
      "http.client",
      "urlopen",
      "boto3",
      "smtplib",
      "ftplib",
      "fetch(",
      'require("http',
      "require('http",
      "node-fetch",
      "axios",
      "undici",
      "xmlhttprequest",
      "https.request",
      "http.request",
      "https.get",
      "http.get",
      // Ruby writes both `Net::HTTP` and `require 'net/http'`; matching only the `::` form missed
      // the require, which is the far more common way it appears in a one-liner.
      "net::http",
      "net/http",
      "open-uri",
      "httparty",
      "lwp",
      "http::",
      "io::socket",
      "curl_init",
      "file_get_contents",
      "fsockopen",
      "curl_exec",
      "socket",
      "http://",
      "https://",
      // #463 — the bare client names. A script whose body is `exec /usr/bin/curl "$@"` names no
      // library and no URL, so every token above missed it: the wrapper was invisible to the file
      // inspection on BOTH the `bash wrapper.sh` path and the direct-execution path added below.
      // These four are unambiguous — nothing is called `aria2c` by accident — and the cost of the
      // one false positive they can cause (a script that merely mentions curl in a comment) is a
      // single proxied request, which is the trade this whole module is built around.
      "curl",
      "wget",
      "aria2c",
      "httpie"
    ];
    BY_SUBCOMMAND = {
      git: ["clone", "fetch", "pull", "push", "remote", "ls-remote", "submodule", "send-email"],
      npm: ["install", "i", "ci", "add", "publish", "audit", "update", "up", "outdated", "dedupe", "login", "adduser", "view", "search", "pack", "exec", "create", "link"],
      yarn: ["install", "add", "up", "upgrade", "publish", "audit", "dlx", "create"],
      pnpm: ["install", "i", "add", "update", "publish", "audit", "dlx", "create", "fetch"],
      pip: ["install", "download", "wheel", "search"],
      pip3: ["install", "download", "wheel", "search"],
      cargo: ["fetch", "publish", "install", "update", "add", "search", "login", "yank"],
      go: ["get", "install", "mod"],
      kubectl: ["get", "apply", "delete", "describe", "logs", "exec", "port-forward", "create", "patch", "rollout", "scale", "top", "cp", "attach", "proxy"],
      terraform: ["init", "apply", "plan", "refresh", "providers", "import", "destroy"],
      docker: ["push", "pull", "login", "search"],
      helm: ["install", "upgrade", "repo", "pull", "search"],
      brew: ["install", "update", "upgrade", "fetch"],
      apt: ["update", "install", "upgrade"],
      "apt-get": ["update", "install", "upgrade"]
    };
    WRAPPERS = {
      env: { valueFlags: ["-u", "--unset", "-C", "--chdir", "-S", "--split-string"] },
      sudo: { valueFlags: ["-u", "--user", "-g", "--group", "-p", "--prompt", "-C", "-h", "--host", "-U", "-r", "--role", "-t", "--type"] },
      command: { valueFlags: [] },
      exec: { valueFlags: ["-a"] },
      builtin: { valueFlags: [] },
      nohup: { valueFlags: [] },
      setsid: { valueFlags: [] },
      stdbuf: { valueFlags: ["-i", "-o", "-e"] },
      ionice: { valueFlags: ["-c", "-n", "-p"] },
      nice: { valueFlags: ["-n", "--adjustment"] },
      timeout: { valueFlags: ["-s", "--signal", "-k", "--kill-after"], skipFirstOperand: true },
      xargs: { valueFlags: ["-I", "-n", "-P", "-d", "-a", "-E", "-s"] },
      watch: { valueFlags: ["-n", "--interval"] },
      proxychains: { valueFlags: ["-f"] }
    };
    SHELLS = /* @__PURE__ */ new Set(["sh", "bash", "zsh", "dash", "ksh", "busybox"]);
    MAX_SCRIPT_BYTES = 256 * 1024;
    MAX_DEPTH = 6;
  }
});

// daemon/znxr-hook.ts
var path4 = __toESM(require("path"));

// daemon/lib/patterns.ts
var zlib = __toESM(require("zlib"));
var j = (...parts) => parts.join("");
var CONN_PW_PLACEHOLDERS = /* @__PURE__ */ new Set([
  "password",
  "passwd",
  "passw0rd",
  "password1",
  "password123",
  "changeme",
  "change-me",
  "your_password",
  "yourpassword",
  "your-password",
  "db_password",
  "dbpassword",
  "placeholder",
  "example",
  "secret",
  "mysecret",
  "supersecret",
  "notsecret",
  "redacted",
  "username",
  "hunter2",
  "test",
  "test123",
  "admin",
  "root",
  "guest"
]);
function isLikelyConnPassword(v) {
  if (v.length < 8) return false;
  if (new Set(v).size < 3) return false;
  if (CONN_PW_PLACEHOLDERS.has(v.toLowerCase())) return false;
  if (/^[x*.\-_]+$|^<.*>$|^\{.*\}$|^\$\{.*\}$/.test(v)) return false;
  return true;
}
var KNOWN_EXAMPLE_SECRETS = /* @__PURE__ */ new Set([
  "AKIAIOSFODNN7EXAMPLE"
  // canonical AWS docs example access key
]);
function isDocExample(v) {
  if (KNOWN_EXAMPLE_SECRETS.has(v)) return true;
  if (/example|sample|placeholder/i.test(v)) return true;
  return false;
}
var rejectDocExamples = (v) => !isDocExample(v);
function hasRepeatedCharBody(v, prefixLen) {
  const body = v.slice(prefixLen);
  return body.length >= 12 && new Set(body).size === 1;
}
var rejectAwsAccessKeyExample = (v) => rejectDocExamples(v) && !hasRepeatedCharBody(v, 4);
var rejectStripeExample = (v) => rejectDocExamples(v) && !hasRepeatedCharBody(v, 8);
var rejectOpenAIExample = (v) => rejectDocExamples(v) && /[0-9]/.test(v.replace(/^sk-(?:proj-)?/, ""));
var DETECTORS = [
  { type: "Private Key", re: new RegExp(j(
    "-----",
    "BEGIN ",
    "(?:RSA |EC |DSA |OPENSSH |PGP )?",
    "PRIVATE",
    " KEY",
    "(?: BLOCK)?",
    "-----",
    "[\\s\\S]*?",
    "-----",
    "END ",
    "(?:RSA |EC |DSA |OPENSSH |PGP )?",
    "PRIVATE",
    " KEY",
    "(?: BLOCK)?",
    "-----"
  ), "g") },
  { type: "Anthropic API Key", re: new RegExp(j("s", "k", "-", "ant", "-", "api\\d{2}-", "[0-9A-Za-z_-]{24,}"), "g"), host: "api.anthropic.com", validate: rejectDocExamples },
  // sk_live_ only (#141): sk_test_ keys are test-mode, routinely committed to public repos
  // in test fixtures on purpose (low leak value), and Zenux rewrites in place — tokenizing
  // one corrupts the fixture. Matching only sk_live_ keeps the real-leak-value case covered
  // (a live secret key still catches) while eliminating the fixture-corruption FP.
  { type: "Stripe Secret Key", re: new RegExp(j("s", "k", "_", "live_", "[0-9A-Za-z]{16,}"), "g"), host: "api.stripe.com", validate: rejectStripeExample },
  { type: "OpenAI API Key", re: new RegExp(j("s", "k", "-", "(?:proj-)?", "[0-9A-Za-z_-]{20,}"), "g"), host: "api.openai.com", validate: rejectOpenAIExample },
  { type: "AWS Access Key", re: new RegExp(j("A", "K", "IA", "[0-9A-Z]{16}"), "g"), validate: rejectAwsAccessKeyExample },
  // AWS *secret* access key: a bare 40-char base64 string is indistinguishable from a
  // hash, so matching it context-free would false-positive everywhere. Anchor on the
  // canonical assignment (var-name lookbehind, any case) and tokenize ONLY the 40-char
  // value, leaving the key name intact. Trailing class-boundary => exactly 40.
  { type: "AWS Secret Access Key", re: new RegExp(j(
    "(?<=",
    "(?:AWS_SECRET_ACCESS_KEY|AWS_SECRET_KEY|SECRET_ACCESS_KEY)",
    `["']?\\s*[=:]\\s*["']?)`,
    "[A-Za-z0-9/+]{40}",
    "(?![A-Za-z0-9/+])"
  ), "gi"), validate: rejectDocExamples },
  { type: "Slack Token", re: new RegExp(j("xox", "[baprs]", "-", "[0-9A-Za-z-]{10,}"), "g"), validate: rejectDocExamples },
  { type: "GitHub Token", re: new RegExp(j("gh", "[posu]", "_", "[0-9A-Za-z]{36,}"), "g"), validate: rejectDocExamples },
  { type: "Google API Key", re: new RegExp(j("AI", "za", "[0-9A-Za-z_-]{35}"), "g"), validate: rejectDocExamples },
  // High-confidence prefixed tokens (#11): each has a structurally distinct, fixed
  // prefix, so an anchored match is effectively zero-false-positive. Fragment-assembled
  // per the SAFETY NOTE so this source holds no contiguous credential shape.
  { type: "GitHub Fine-grained PAT", re: new RegExp(j("github", "_pat_", "[0-9A-Za-z]{22}", "_", "[0-9A-Za-z]{59}"), "g"), validate: rejectDocExamples },
  { type: "GitLab PAT", re: new RegExp(j("glpat", "-", "[0-9A-Za-z_-]{20}"), "g"), validate: rejectDocExamples },
  { type: "SendGrid API Key", re: new RegExp(j("SG", "\\.", "[0-9A-Za-z_-]{22}", "\\.", "[0-9A-Za-z_-]{43}"), "g"), host: "api.sendgrid.com", validate: rejectDocExamples },
  { type: "npm Token", re: new RegExp(j("npm", "_", "[0-9A-Za-z]{36}"), "g"), validate: rejectDocExamples },
  { type: "DigitalOcean Token", re: new RegExp(j("dop", "_v1_", "[0-9A-Za-z]{64}"), "g"), host: "api.digitalocean.com", validate: rejectDocExamples },
  // Twilio API Key SID + Mailgun key (#106): anchored prefix + fixed-length hex → near-zero FP,
  // like the other high-confidence detectors. Twilio auth secret is the "SK"+32-hex SID; Mailgun
  // legacy keys are "key-"+32-hex. Azure (88-b64) is still deferred — it needs
  // assignment-context anchoring (#120) to stay FP-safe, so it is NOT added here.
  { type: "Twilio API Key", re: new RegExp(j("SK", "[0-9a-f]{32}"), "g"), host: "api.twilio.com", validate: rejectDocExamples },
  { type: "Mailgun API Key", re: new RegExp(j("key", "-", "[0-9a-f]{32}"), "g"), host: "api.mailgun.net", validate: rejectDocExamples },
  // Datadog API keys are structurally bare 32-hex strings, indistinguishable from an MD5 or a
  // content hash on their own — context-free matching would rewrite hashes. Anchored to the
  // documented assignment names, capturing ONLY the value so the variable name survives the
  // rewrite. No canonical host: Datadog has multiple regional API origins, so a co-located URL
  // can bind it and otherwise it stays explicitly TOFU. Ported from the shipped 0.2.4 tree
  // (#304), where it has been live on customer installs while existing in no commit.
  { type: "Datadog API Key", re: new RegExp(j(
    "(?<=",
    "(?:DD_API_KEY|DATADOG_API_KEY)",
    `["']?\\s*[=:]\\s*["']?)`,
    "[0-9a-f]{32}",
    "(?![0-9a-f])"
  ), "gi"), validate: rejectDocExamples },
  // JWT / bearer token (#55): a JSON header always base64url-encodes to the literal
  // prefix `eyJ`, followed by two more base64url segments separated by dots. The
  // `eyJ` + dot-segment shape is structurally distinct enough to be near-zero-FP, and
  // these carry live session/identity (and often a long TTL), so they must be tokenized.
  // The whole `h.p.s` triplet is matched so egress round-trips the exact token.
  { type: "JWT", re: new RegExp(j("eyJ", "[0-9A-Za-z_-]{8,}", "\\.", "[0-9A-Za-z_-]{8,}", "\\.", "[0-9A-Za-z_-]{8,}"), "g"), validate: rejectDocExamples },
  // Credential-bearing URLs: DB connection strings (postgres/mysql/mongodb/redis/amqp)
  // and HTTP basic-auth URLs all share scheme://user:PASSWORD@host. The required
  // user:pass@ shape is structurally distinct, so `postgres://localhost/db` and plain
  // `host:port` URLs never match. Tokenize ONLY the password (between `://user:` and
  // `@`), preserving the rest of the URL. `/` is excluded so a match can't run into the
  // path; raw `/` in a password is invalid unencoded anyway.
  // user is {0,64} so a password-only URL (redis://:pass@host, amqp://:pass@host) is
  // caught too (#55), not just scheme://user:pass@host. The isLikelyConnPassword gate
  // still rejects placeholders, so relaxing the user part adds no false positives.
  { type: "Connection String", re: new RegExp(j(
    "(?<=://[\\w.\\-]{0,64}:)",
    `[^@\\s/"']{1,256}`,
    "(?=@)"
  ), "g"), validate: isLikelyConnPassword }
];
function maskSecret(value) {
  const n = value.length;
  if (n < 16) return "\u2022".repeat(8);
  return value.slice(0, 4) + "\u2022".repeat(8) + value.slice(-4);
}
var ZNXR_TOKEN_RE = /^ZNXR_/;
function scanDirect(text) {
  const found = [];
  for (const d of DETECTORS) {
    try {
      d.re.lastIndex = 0;
      let m;
      while ((m = d.re.exec(text)) !== null) {
        if (m[0].length === 0) {
          d.re.lastIndex++;
          continue;
        }
        if (ZNXR_TOKEN_RE.test(m[0])) continue;
        if (!d.validate || d.validate(m[0])) {
          found.push({ type: d.type, value: m[0], start: m.index, end: m.index + m[0].length, host: d.host });
        }
      }
    } catch {
    }
  }
  return found;
}
var MAX_RUN = 8192;
var ENCODINGS = [
  { kind: "base64", re: new RegExp(`[A-Za-z0-9+/]{24,${MAX_RUN}}={0,2}`, "g"), decode: (s) => Buffer.from(s, "base64").toString("utf8") },
  { kind: "base64url", re: new RegExp(`[A-Za-z0-9_-]{24,${MAX_RUN}}`, "g"), decode: (s) => Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8") },
  { kind: "hex", re: new RegExp(`[0-9a-fA-F]{40,${MAX_RUN}}`, "g"), decode: (s) => Buffer.from(s.slice(0, s.length - s.length % 2), "hex").toString("utf8") },
  // Double-base64: base64(base64(secret)). The single 'base64' pass above decodes once and
  // sees still-base64 text (no match); this pass decodes twice. FP-safe — only fires if the
  // twice-decoded bytes contain a real detector hit.
  {
    kind: "base64x2",
    re: new RegExp(`[A-Za-z0-9+/]{24,${MAX_RUN}}={0,2}`, "g"),
    decode: (s) => Buffer.from(Buffer.from(s, "base64").toString("utf8"), "base64").toString("utf8")
  },
  // gzip+base64: a common exfil transform. Output is bounded (maxOutputLength) so a gzip bomb
  // can't blow up memory and fail the hook open — same crash-safety rationale as MAX_RUN (#56).
  {
    kind: "gzip+base64",
    re: new RegExp(`[A-Za-z0-9+/]{24,${MAX_RUN}}={0,2}`, "g"),
    decode: (s) => zlib.gunzipSync(Buffer.from(s, "base64"), { maxOutputLength: 65536 }).toString("utf8")
  }
];
function scanEncoded(text) {
  const found = [];
  for (const enc of ENCODINGS) {
    try {
      enc.re.lastIndex = 0;
      let m;
      while ((m = enc.re.exec(text)) !== null) {
        const run = m[0];
        let decoded = "";
        try {
          decoded = enc.decode(run);
        } catch {
          continue;
        }
        if (!decoded) continue;
        const inner = scanDirect(decoded);
        if (inner.length) {
          found.push({ type: `${inner[0].type} (${enc.kind})`, value: run, start: m.index, end: m.index + run.length, host: inner[0].host });
        }
      }
    } catch {
    }
  }
  return found;
}
var INVISIBLE = /* @__PURE__ */ new Set([
  8203,
  8204,
  8205,
  8206,
  8207,
  // zero-width space/non-joiner/joiner, LTR/RTL marks
  8288,
  8289,
  8290,
  8291,
  8292,
  // word joiner, invisible operators
  65279,
  // BOM / zero-width no-break space
  173,
  // soft hyphen
  6158
  // Mongolian vowel separator
]);
function scanInvisible(text) {
  let hasInvisible = false;
  for (let i = 0; i < text.length; i++) {
    if (INVISIBLE.has(text.charCodeAt(i))) {
      hasInvisible = true;
      break;
    }
  }
  if (!hasInvisible) return [];
  let stripped = "";
  const map = [];
  for (let i = 0; i < text.length; i++) {
    if (INVISIBLE.has(text.charCodeAt(i))) continue;
    stripped += text[i];
    map.push(i);
  }
  if (!stripped) return [];
  const out = [];
  for (const m of scanDirect(stripped)) {
    const start = map[m.start];
    const end = map[m.end - 1] + 1;
    if (start === void 0 || end === void 0) continue;
    out.push({ type: m.type, value: m.value, start, end, host: m.host });
  }
  return out;
}
function findSecrets(text) {
  if (!text) return [];
  const found = [...scanDirect(text), ...scanEncoded(text), ...scanInvisible(text)];
  found.sort((a, b) => a.start - b.start || b.end - b.start - (a.end - a.start));
  const out = [];
  let lastEnd = -1;
  for (const m of found) {
    if (m.start >= lastEnd) {
      out.push(m);
      lastEnd = m.end;
    }
  }
  return out;
}
var HOST_RE = /https?:\/\/(?:[^/@\s"']*@)?([^/:\s"'@]+)/gi;
function intendedHost(text, m) {
  if (m.type === "Connection String" && text[m.end] === "@") {
    const h = text.slice(m.end + 1).match(/^([^:/?#\s"'@]+)/);
    if (h) return h[1].toLowerCase();
  }
  if (m.host) return m.host;
  const hosts = /* @__PURE__ */ new Set();
  let u;
  HOST_RE.lastIndex = 0;
  while ((u = HOST_RE.exec(text)) !== null) hosts.add(u[1].toLowerCase());
  if (hosts.size === 1) return [...hosts][0];
  return m.host ?? null;
}

// daemon/lib/hook-matchers.ts
var INPUT_SCAN_EXEMPT = /* @__PURE__ */ new Set([
  "Read",
  "Glob",
  "Grep",
  "TodoWrite",
  "NotebookRead"
]);
function shouldScanInput(toolName) {
  return !INPUT_SCAN_EXEMPT.has(toolName);
}

// daemon/lib/json-preserve.ts
var import_crypto = require("crypto");
var NONCE = (0, import_crypto.randomBytes)(8).toString("hex");
var mark = (i) => `__ZNXRNUM_${NONCE}_${i}__`;
var NUMBER_RE = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
function isLossy(literal) {
  const n = Number(literal);
  if (!Number.isFinite(n)) return true;
  return String(n) !== literal;
}
function parsePreservingNumbers(text) {
  const literals = [];
  let out = "";
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    if (ch === '"') {
      const start = i++;
      while (i < n) {
        if (text[i] === "\\") {
          i += 2;
          continue;
        }
        if (text[i] === '"') {
          i++;
          break;
        }
        i++;
      }
      out += text.slice(start, i);
      continue;
    }
    if (ch === "-" || ch >= "0" && ch <= "9") {
      NUMBER_RE.lastIndex = i;
      const m = NUMBER_RE.exec(text);
      if (m && m.index === i) {
        const lit = m[0];
        if (isLossy(lit)) {
          out += JSON.stringify(mark(literals.length));
          literals.push(lit);
        } else {
          out += lit;
        }
        i += lit.length;
        continue;
      }
    }
    out += ch;
    i++;
  }
  const value = JSON.parse(out);
  return {
    value,
    restore(serialized) {
      if (literals.length === 0) return serialized;
      let r = serialized;
      for (let k = 0; k < literals.length; k++) {
        r = r.split(JSON.stringify(mark(k))).join(literals[k]);
      }
      return r;
    }
  };
}

// daemon/lib/vault.ts
var import_crypto3 = require("crypto");
var fs2 = __toESM(require("fs"));
var path2 = __toESM(require("path"));
var os2 = __toESM(require("os"));

// daemon/lib/audit.ts
var fs = __toESM(require("fs"));
var path = __toESM(require("path"));
var os = __toESM(require("os"));
var import_crypto2 = require("crypto");
var DIR = process.env.ZENUX_DIR || path.join(os.homedir(), ".zenux");
var LOG = path.join(DIR, "audit.jsonl");
function newEvent(e) {
  return { id: (0, import_crypto2.randomBytes)(8).toString("hex"), ts: (/* @__PURE__ */ new Date()).toISOString(), ...e };
}
var DEDUP_WINDOW_MS = 5e3;
var DEDUP_TAIL_BYTES = 16384;
var DEDUPED_EVENTS = /* @__PURE__ */ new Set(["INTERCEPTED", "OUTPUT_INTERCEPTED"]);
var DEDUP_KEYS = [
  "event",
  "tool",
  "secretType",
  "token",
  "session",
  "surface",
  "preview",
  "secretLength",
  "field",
  "project",
  "targetPath"
];
function dedupKey(e) {
  return DEDUP_KEYS.map((k) => JSON.stringify(e[k] ?? null)).join("");
}
function readTailLines(maxBytes) {
  let fd;
  try {
    fd = fs.openSync(LOG, "r");
  } catch {
    return [];
  }
  try {
    const size = fs.fstatSync(fd).size;
    const start = Math.max(0, size - maxBytes);
    const buf = Buffer.alloc(size - start);
    fs.readSync(fd, buf, 0, buf.length, start);
    return buf.toString("utf8").split("\n").filter(Boolean);
  } catch {
    return [];
  } finally {
    fs.closeSync(fd);
  }
}
function isRecentDuplicate(e) {
  if (!DEDUPED_EVENTS.has(e.event)) return false;
  const key2 = dedupKey(e);
  const t = Date.parse(e.ts);
  for (const line of readTailLines(DEDUP_TAIL_BYTES)) {
    let prev;
    try {
      prev = JSON.parse(line);
    } catch {
      continue;
    }
    if (dedupKey(prev) !== key2) continue;
    const dt = t - Date.parse(prev.ts);
    if (dt >= 0 && dt < DEDUP_WINDOW_MS) return true;
  }
  return false;
}
function append(e) {
  fs.mkdirSync(DIR, { recursive: true, mode: 448 });
  if (isRecentDuplicate(e)) return;
  fs.appendFileSync(LOG, JSON.stringify(e) + "\n", { mode: 384 });
}

// daemon/lib/vault.ts
var DIR2 = process.env.ZENUX_DIR || path2.join(os2.homedir(), ".zenux");
var KEY_FILE = path2.join(DIR2, "vault.key");
var DB_FILE = path2.join(DIR2, "vault.db");
var LOCK_FILE = path2.join(DIR2, "vault.db.lock");
var LOCK_STALE_MS = 5e3;
var LOCK_TIMEOUT_MS = 5e3;
var LOCK_RETRY_MS = 20;
function ensureDir() {
  fs2.mkdirSync(DIR2, { recursive: true, mode: 448 });
  fs2.chmodSync(DIR2, 448);
}
function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}
function acquireLock() {
  ensureDir();
  const start = Date.now();
  for (; ; ) {
    try {
      fs2.closeSync(fs2.openSync(LOCK_FILE, "wx"));
      return () => {
        try {
          fs2.unlinkSync(LOCK_FILE);
        } catch {
        }
      };
    } catch (err) {
      if (err.code !== "EEXIST") throw err;
      try {
        if (Date.now() - fs2.statSync(LOCK_FILE).mtimeMs > LOCK_STALE_MS) {
          try {
            fs2.unlinkSync(LOCK_FILE);
          } catch {
          }
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() - start > LOCK_TIMEOUT_MS) return () => {
      };
      sleepSync(LOCK_RETRY_MS);
    }
  }
}
function withLock(fn) {
  const release = acquireLock();
  try {
    return fn();
  } finally {
    release();
  }
}
function dbHasEntries() {
  let raw;
  try {
    raw = fs2.readFileSync(DB_FILE, "utf8");
  } catch {
    return false;
  }
  try {
    const db = JSON.parse(raw);
    return !!db && typeof db === "object" && !Array.isArray(db) && Object.keys(db).length > 0;
  } catch {
    return false;
  }
}
var VaultKeyMissingError = class extends Error {
  constructor() {
    super(
      "vault.key is missing but vault.db still holds entries. Zenux will not create a replacement key: the existing entries were sealed under the old one, so a new key would leave every ZNXR_ token already in your files permanently unresolvable. Restore vault.key from a backup, or move vault.db aside to start a new vault."
    );
    this.name = "VaultKeyMissingError";
  }
};
function loadKey() {
  ensureDir();
  if (!fs2.existsSync(KEY_FILE) && dbHasEntries()) throw new VaultKeyMissingError();
  try {
    const k = (0, import_crypto3.randomBytes)(32);
    const fd = fs2.openSync(KEY_FILE, "wx", 384);
    try {
      fs2.writeSync(fd, k.toString("hex"));
      fs2.fsyncSync(fd);
    } finally {
      fs2.closeSync(fd);
    }
    return k;
  } catch (err) {
    if (err.code !== "EEXIST") throw err;
  }
  return Buffer.from(fs2.readFileSync(KEY_FILE, "utf8").trim(), "hex");
}
var _key = null;
function key() {
  return _key ||= loadKey();
}
function aadFor(token, type, allowedHost) {
  const parts = ["ZNXRv1", token, type, allowedHost ?? " "];
  return Buffer.from(parts.map((p) => `${Buffer.byteLength(p, "utf8")}:${p}`).join(""), "utf8");
}
function encrypt(plain, aad) {
  const iv = (0, import_crypto3.randomBytes)(12);
  const c = (0, import_crypto3.createCipheriv)("aes-256-gcm", key(), iv);
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return [iv.toString("hex"), c.getAuthTag().toString("hex"), ct.toString("hex")].join(":");
}
var GCM_TAG_BYTES = 16;
function decodeGcmTag(tagHex) {
  if (typeof tagHex !== "string" || !/^[0-9a-f]{32}$/i.test(tagHex)) {
    throw new Error("invalid AES-GCM authentication tag");
  }
  return Buffer.from(tagHex, "hex");
}
function decrypt(enc, aad) {
  const [ivh, tagh, cth] = enc.split(":");
  const d = (0, import_crypto3.createDecipheriv)(
    "aes-256-gcm",
    key(),
    Buffer.from(ivh, "hex"),
    { authTagLength: GCM_TAG_BYTES }
  );
  if (aad) d.setAAD(aad);
  d.setAuthTag(decodeGcmTag(tagh));
  return Buffer.concat([d.update(Buffer.from(cth, "hex")), d.final()]).toString("utf8");
}
function decryptEntry(e) {
  return decrypt(e.enc, e.aad === 1 ? aadFor(e.token, e.type, e.allowedHost) : null);
}
function tokenFor(secret) {
  return "ZNXR_" + (0, import_crypto3.createHmac)("sha256", key()).update(secret).digest("hex").slice(0, 24);
}
var VaultUnreadableError = class extends Error {
  constructor(cause, preserved) {
    super(
      `~/.zenux/vault.db exists but could not be read (${cause}). Zenux will not issue or resolve tokens against a vault it cannot see, because doing so would mint tokens whose plaintext is stored nowhere and overwrite credentials that may still be recoverable.` + (preserved ? ` The damaged file was copied to ${preserved}.` : "")
    );
    this.cause = cause;
    this.preserved = preserved;
    this.name = "VaultUnreadableError";
  }
};
function preserveDamaged() {
  const dest = `${DB_FILE}.corrupt.${Date.now()}`;
  try {
    if (fs2.readdirSync(DIR2).some((f) => f.startsWith(path2.basename(DB_FILE) + ".corrupt."))) {
      return null;
    }
    fs2.copyFileSync(DB_FILE, dest);
    fs2.chmodSync(dest, 384);
    return dest;
  } catch {
    return null;
  }
}
function load() {
  ensureDir();
  if (!fs2.existsSync(DB_FILE)) return {};
  let raw;
  try {
    raw = fs2.readFileSync(DB_FILE, "utf8");
  } catch (e) {
    throw new VaultUnreadableError(e?.code || "read failed", null);
  }
  if (raw.trim() === "") throw new VaultUnreadableError("the file is empty", preserveDamaged());
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new VaultUnreadableError("the contents are not valid JSON", preserveDamaged());
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new VaultUnreadableError("the contents are not a vault object", preserveDamaged());
  }
  return parsed;
}
function save(db) {
  ensureDir();
  const tmp = `${DB_FILE}.tmp.${process.pid}.${(0, import_crypto3.randomBytes)(4).toString("hex")}`;
  const fd = fs2.openSync(tmp, "w", 384);
  try {
    fs2.writeSync(fd, JSON.stringify(db, null, 2));
    fs2.fsyncSync(fd);
  } finally {
    fs2.closeSync(fd);
  }
  fs2.renameSync(tmp, DB_FILE);
}
function issue(secret, type, allowedHost = null, ev = {}) {
  return withLock(() => {
    const db = load();
    const token = tokenFor(secret);
    const e = db[token];
    if (!e) {
      db[token] = {
        token,
        type,
        enc: encrypt(secret, aadFor(token, type, allowedHost)),
        allowedHost,
        aad: 1,
        created: (/* @__PURE__ */ new Date()).toISOString(),
        lastUsed: null,
        useCount: 0,
        preview: ev.preview,
        secretLength: ev.secretLength,
        caughtVia: ev.caughtVia,
        field: ev.field,
        project: ev.project
      };
      save(db);
      return token;
    }
    let changed = false;
    if (!e.allowedHost && allowedHost) {
      let plain;
      try {
        plain = decryptEntry(e);
      } catch {
        try {
          append(newEvent({
            event: "VAULT_TAMPERED",
            tool: "vault",
            token,
            meta: "entry failed authentication on re-issue \u2014 not upgraded, left as found"
          }));
        } catch {
        }
        return token;
      }
      e.enc = encrypt(plain, aadFor(e.token, e.type, allowedHost));
      e.allowedHost = allowedHost;
      e.aad = 1;
      changed = true;
    }
    for (const k of ["preview", "secretLength", "caughtVia", "field", "project"]) {
      if (e[k] == null && ev[k] != null) {
        e[k] = ev[k];
        changed = true;
      }
    }
    if (changed) save(db);
    return token;
  });
}

// daemon/lib/ca.ts
var import_child_process = require("child_process");
var fs3 = __toESM(require("fs"));
var path3 = __toESM(require("path"));
var os3 = __toESM(require("os"));
var DIR3 = process.env.ZENUX_DIR || path3.join(os3.homedir(), ".zenux");
var CA_DIR = path3.join(DIR3, "ca");
var HOSTS = path3.join(CA_DIR, "hosts");
var CA_KEY = path3.join(CA_DIR, "ca.key");
var CA_CRT = path3.join(CA_DIR, "ca.crt");
var LEAF_KEY = path3.join(CA_DIR, "leaf.key");
function ssl(args, input) {
  const r = (0, import_child_process.spawnSync)("openssl", args, { input, encoding: "utf8" });
  if (r.status !== 0) {
    throw new Error(`openssl ${args.join(" ")} failed: ${r.stderr || r.stdout}`);
  }
  return r.stdout;
}
function ensureDirs() {
  fs3.mkdirSync(HOSTS, { recursive: true, mode: 448 });
}
function ensureCA() {
  ensureDirs();
  if (!fs3.existsSync(CA_KEY) || !fs3.existsSync(CA_CRT)) {
    ssl(["genrsa", "-out", CA_KEY, "2048"]);
    fs3.chmodSync(CA_KEY, 384);
    ssl([
      "req",
      "-x509",
      "-new",
      "-nodes",
      "-key",
      CA_KEY,
      "-sha256",
      "-days",
      "3650",
      "-out",
      CA_CRT,
      "-subj",
      "/O=Zenux/CN=Zenux Local CA",
      "-addext",
      "basicConstraints=critical,CA:TRUE,pathlen:0",
      "-addext",
      "keyUsage=critical,keyCertSign,cRLSign"
    ]);
    fs3.chmodSync(CA_CRT, 420);
  }
  if (!fs3.existsSync(LEAF_KEY)) {
    ssl(["genrsa", "-out", LEAF_KEY, "2048"]);
    fs3.chmodSync(LEAF_KEY, 384);
  }
}
function caCertPath() {
  ensureCA();
  return CA_CRT;
}

// daemon/znxr-hook.ts
var PROXY_PORT = Number(process.env.ZNXR_PROXY_PORT || 14322);
var AUTO_EGRESS = process.env.ZNXR_AUTO_EGRESS !== "0";
var PROXY_MARKER = "ZNXR_EGRESS_ON";
var { shouldRouteThroughZenux: shouldRouteThroughZenux2 } = (init_egress_route(), __toCommonJS(egress_route_exports));
function noProxyValue() {
  const out = ["localhost", "127.0.0.1", "::1"];
  const seen = new Set(out);
  for (const key2 of ["NO_PROXY", "no_proxy"]) {
    for (const raw of (process.env[key2] || "").split(",")) {
      const part = raw.trim();
      if (part && !seen.has(part)) {
        seen.add(part);
        out.push(part);
      }
    }
  }
  return out.join(",");
}
function proxyEnvPrefix() {
  if (!AUTO_EGRESS) return "";
  let ca;
  try {
    ca = caCertPath();
  } catch {
    return "";
  }
  const p = `http://127.0.0.1:${PROXY_PORT}`;
  const vars = [
    `${PROXY_MARKER}=1`,
    `HTTP_PROXY=${p}`,
    `HTTPS_PROXY=${p}`,
    `http_proxy=${p}`,
    `https_proxy=${p}`,
    // NODE_USE_ENV_PROXY makes Node's own http/https and native fetch honour the proxy env.
    // Without it node:http ignores HTTP_PROXY entirely — measured: a credential sent with
    // http.request reached the destination (200) with the variables set, and is refused (403)
    // once this is added. Largest single client-class bypass on this platform.
    "NODE_USE_ENV_PROXY=1",
    `ALL_PROXY=${p}`,
    `all_proxy=${p}`,
    `NO_PROXY=${noProxyValue()}`,
    `no_proxy=${noProxyValue()}`,
    `NODE_EXTRA_CA_CERTS='${ca}'`,
    `CURL_CA_BUNDLE='${ca}'`,
    `REQUESTS_CA_BUNDLE='${ca}'`,
    `GIT_SSL_CAINFO='${ca}'`,
    `SSL_CERT_FILE='${ca}'`,
    // Node's built-in fetch/undici (what the Anthropic & OpenAI JS SDKs use) does NOT honour
    // HTTP_PROXY on its own, so a tokenized Node-SDK call would go DIRECT to the provider and
    // fail unresolved (#134). NODE_USE_ENV_PROXY=1 makes Node's internal undici route through
    // the proxy env we set above. Additive & version-safe: Node builds that don't support the
    // flag simply ignore it (behaviour = today's known limit). Legacy http/https modules are
    // still not covered — documented residual.
    `NODE_USE_ENV_PROXY=1`
  ];
  return "export " + vars.join(" ") + "; ";
}
function emitHookError(reason) {
  try {
    append(newEvent({ event: "HOOK_ERROR", tool: "hook", surface: "cli", meta: reason }));
    return true;
  } catch {
    return false;
  }
}
function degraded(reason) {
  process.stdout.write(JSON.stringify({
    systemMessage: `Zenux did not scan this tool call \u2014 ${reason}. The call ran unprotected. Check that ~/.zenux exists and is writable, then run: zenux verify`
  }));
}
function failOpen(reason) {
  emitHookError(reason);
  degraded(reason);
}
function blockKnownSecret() {
  const message = "Zenux blocked this tool call: it recognized a credential but the vault could not store it safely. The raw input was not executed. Check that ~/.zenux is healthy and writable, then run: zenux verify";
  try {
    append(newEvent({
      event: "VAULT_ERROR",
      tool: "hook",
      surface: "cli",
      meta: "recognized credential blocked because the vault could not seal it"
    }));
  } catch {
  }
  process.stdout.write(JSON.stringify({
    systemMessage: message,
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: "deny",
      permissionDecisionReason: message
    }
  }));
}
var VaultSealFailure = class extends Error {
  constructor() {
    super("vault could not seal a recognized credential");
    this.name = "VaultSealFailure";
  }
};
var STDIN_TIMEOUT_MS = 8e3;
var MAX_SCAN_BYTES = 20 << 20;
function readStdin() {
  return new Promise((resolve) => {
    let data = "";
    let done = false;
    const finish = (timedOut) => {
      if (done) return;
      done = true;
      clearTimeout(t);
      resolve({ data, timedOut });
    };
    const t = setTimeout(() => finish(true), STDIN_TIMEOUT_MS);
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (c) => data += c);
    process.stdin.on("end", () => finish(false));
    process.stdin.on("error", () => finish(false));
  });
}
function tokenizeField(text, tool, field, ctx) {
  const matches = findSecrets(text);
  if (matches.length === 0) return { out: text, events: [] };
  const events = [];
  let out = "";
  let cursor = 0;
  for (const m of matches) {
    const preview = maskSecret(m.value);
    const secretLength = m.value.length;
    const boundHost = intendedHost(text, m);
    let token;
    try {
      token = issue(m.value, m.type, boundHost, {
        preview,
        secretLength,
        caughtVia: tool,
        field,
        project: ctx.project
      });
    } catch {
      throw new VaultSealFailure();
    }
    if (!token) throw new VaultSealFailure();
    out += text.slice(cursor, m.start) + token;
    cursor = m.end;
    events.push(newEvent({
      event: "INTERCEPTED",
      tool,
      secretType: m.type,
      token,
      preview,
      secretLength,
      field,
      project: ctx.project,
      targetPath: ctx.targetPath,
      session: ctx.session,
      surface: "cli"
    }));
  }
  out += text.slice(cursor);
  return { out, events };
}
function deepTokenize(value, fieldPath, tool, ctx, sink) {
  if (typeof value === "string") {
    if (!value) return value;
    const { out, events } = tokenizeField(value, tool, fieldPath || "input", ctx);
    if (events.length) {
      sink.changed = true;
      sink.events.push(...events);
    }
    return out;
  }
  if (Array.isArray(value)) {
    return value.map((v, i) => deepTokenize(v, `${fieldPath}[${i}]`, tool, ctx, sink));
  }
  if (value && typeof value === "object") {
    const o = {};
    for (const [k, v] of Object.entries(value)) {
      o[k] = deepTokenize(v, fieldPath ? `${fieldPath}.${k}` : k, tool, ctx, sink);
    }
    return o;
  }
  return value;
}
async function main() {
  const { data: raw, timedOut } = await readStdin();
  if (timedOut) {
    failOpen(`stdin read timed out (>${STDIN_TIMEOUT_MS / 1e3}s) \u2014 call allowed unscanned`);
    return;
  }
  if (Buffer.byteLength(raw, "utf8") > MAX_SCAN_BYTES) {
    failOpen(`payload is ${Math.floor(Buffer.byteLength(raw, "utf8") / (1 << 20))} MB, above the ${MAX_SCAN_BYTES / (1 << 20)} MB scan budget \u2014 call allowed unscanned`);
    return;
  }
  let preserved;
  try {
    preserved = parsePreservingNumbers(raw);
  } catch {
    failOpen("stdin payload was not valid JSON \u2014 call allowed unchanged");
    return;
  }
  const payload = preserved.value;
  const firstStr = (...v) => v.find((x) => typeof x === "string" && x.length > 0);
  const tool = payload.tool_name || payload.tool || "";
  const input = payload.tool_input || payload.toolInput || {};
  const cwd = payload.cwd || payload.workdir || "";
  const ctx = {
    session: payload.session_id || payload.sessionId || void 0,
    project: cwd ? path4.basename(cwd) : void 0,
    // #196: capture the path this call was about to write, so the audit can answer
    // "which of my files holds a token now?". Every tool that writes names its target in
    // one of these; a tool with none (Bash, WebFetch, most MCP calls) simply has no path.
    targetPath: firstStr(input.file_path, input.notebook_path, input.path, input.filePath)
  };
  if (!shouldScanInput(tool)) {
    process.stdout.write("{}");
    return;
  }
  const sink = { changed: false, events: [] };
  const updated = deepTokenize(input, "", tool, ctx, sink);
  for (const e of sink.events) {
    try {
      append(e);
    } catch {
    }
  }
  let didRoute = false;
  if (/^bash$/i.test(tool) && typeof updated.command === "string" && !updated.command.includes(PROXY_MARKER) && !/^\s*([;&|)]|&&|\|\|)/.test(updated.command) && (sink.changed || shouldRouteThroughZenux2(updated.command).route)) {
    try {
      const prefix = proxyEnvPrefix();
      if (prefix) {
        updated.command = prefix + updated.command;
        didRoute = true;
      }
    } catch {
    }
  }
  if (sink.changed || didRoute) {
    process.stdout.write(preserved.restore(JSON.stringify({
      // No permissionDecision: Claude Code evaluates the user's own permission rules against the
      // rewritten input. 'allow' here skipped the user's prompt for every routed command (curl | bash, npx).
      hookSpecificOutput: { hookEventName: "PreToolUse", updatedInput: updated }
    })));
  } else {
    process.stdout.write("{}");
  }
}
main().catch((err) => {
  if (err instanceof VaultSealFailure) {
    blockKnownSecret();
    return;
  }
  failOpen(`hook threw: ${err?.name || "error"} \u2014 call allowed unchanged`);
});
