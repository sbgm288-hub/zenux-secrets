"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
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

// daemon/znxr-prompt-hook.ts
var fs3 = __toESM(require("fs"));
var os3 = __toESM(require("os"));
var path3 = __toESM(require("path"));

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

// daemon/lib/vault.ts
var import_crypto2 = require("crypto");
var fs2 = __toESM(require("fs"));
var path2 = __toESM(require("path"));
var os2 = __toESM(require("os"));

// daemon/lib/audit.ts
var fs = __toESM(require("fs"));
var path = __toESM(require("path"));
var os = __toESM(require("os"));
var import_crypto = require("crypto");
var DIR = process.env.ZENUX_DIR || path.join(os.homedir(), ".zenux");
var LOG = path.join(DIR, "audit.jsonl");
function newEvent(e) {
  return { id: (0, import_crypto.randomBytes)(8).toString("hex"), ts: (/* @__PURE__ */ new Date()).toISOString(), ...e };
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
    const k = (0, import_crypto2.randomBytes)(32);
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
  const iv = (0, import_crypto2.randomBytes)(12);
  const c = (0, import_crypto2.createCipheriv)("aes-256-gcm", key(), iv);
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
  const d = (0, import_crypto2.createDecipheriv)(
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
  return "ZNXR_" + (0, import_crypto2.createHmac)("sha256", key()).update(secret).digest("hex").slice(0, 24);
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
  const tmp = `${DB_FILE}.tmp.${process.pid}.${(0, import_crypto2.randomBytes)(4).toString("hex")}`;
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

// daemon/znxr-prompt-hook.ts
var DIR3 = process.env.ZENUX_DIR || path3.join(os3.homedir(), ".zenux");
var SAVED_DIR = path3.join(DIR3, "blocked-prompts");
var MODE = process.env.ZNXR_PROMPT_MODE === "warn" ? "warn" : "block";
var STDIN_TIMEOUT_MS = 8e3;
function readStdin() {
  return new Promise((resolve) => {
    let data = "";
    let done = false;
    const onData = (c) => {
      data += c;
    };
    const onEnd = () => finish(false);
    const onError = () => finish(false);
    function finish(timedOut) {
      if (done) return;
      done = true;
      clearTimeout(t);
      process.stdin.removeListener("data", onData);
      process.stdin.removeListener("end", onEnd);
      process.stdin.removeListener("error", onError);
      process.stdin.pause();
      resolve({ data, timedOut });
    }
    const t = setTimeout(() => finish(true), STDIN_TIMEOUT_MS);
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", onData);
    process.stdin.on("end", onEnd);
    process.stdin.on("error", onError);
  });
}
function emitHookError(reason) {
  try {
    append(newEvent({ event: "HOOK_ERROR", tool: "prompt", surface: "cli", meta: reason }));
  } catch {
  }
}
function allow() {
  process.stdout.write("{}");
}
function degraded(reason) {
  process.stdout.write(JSON.stringify({
    systemMessage: `Zenux did not scan this message for credentials \u2014 ${reason}. The message was sent unscanned. Check that ~/.zenux exists and is writable, then run: zenux verify`
  }));
}
function failOpen(reason) {
  emitHookError(reason);
  degraded(reason);
}
function blockUnsealed(count) {
  emitHookError("prompt blocked: recognized credential(s) the vault could not seal");
  const plural = count === 1 ? "" : "s";
  const reason = `Zenux blocked this message: it contains ${count} credential${plural}, and the vault could not store them safely, so the model never received the message. It was not saved, because the copy would hold the raw credential. Remove the credential and send it again, or fix Zenux first: check that ~/.zenux is healthy and writable, then run: zenux verify`;
  process.stdout.write(JSON.stringify({ decision: "block", reason }));
}
function saveTokenizedPrompt(text) {
  try {
    fs3.mkdirSync(SAVED_DIR, { recursive: true, mode: 448 });
    fs3.chmodSync(SAVED_DIR, 448);
    const name = `${(/* @__PURE__ */ new Date()).toISOString().replace(/[:.]/g, "-")}.txt`;
    const file = path3.join(SAVED_DIR, name);
    fs3.writeFileSync(file, text, { mode: 384 });
    pruneSaved();
    return file;
  } catch {
    return "";
  }
}
function pruneSaved() {
  try {
    const files = fs3.readdirSync(SAVED_DIR).filter((f) => f.endsWith(".txt")).sort();
    for (const f of files.slice(0, Math.max(0, files.length - 50))) {
      fs3.rmSync(path3.join(SAVED_DIR, f), { force: true });
    }
  } catch {
  }
}
function buildRefusal(caught, savedPath) {
  const lines = [];
  const plural = caught.length > 1 ? "s" : "";
  lines.push(`Zenux blocked this message: it contains ${caught.length} credential${plural}, and a pasted credential goes straight into the model's context where nothing can take it back.`);
  lines.push("");
  lines.push("Vaulted and replaced:");
  for (const c of caught) lines.push(`  ${c.type}  ${c.preview}  ->  ${c.token}`);
  lines.push("");
  lines.push(`The token${plural} resolve${caught.length > 1 ? "" : "s"} to the real value only at the bound host, through the local proxy \u2014 so paste the token where you would have pasted the key and everything downstream still works.`);
  if (savedPath) {
    lines.push("");
    lines.push(`Your message was NOT lost. It is saved with the credential${plural} already swapped for the token${plural}:`);
    lines.push(`  ${savedPath}`);
    lines.push("Paste that back and send it.");
  }
  lines.push("");
  lines.push("To let prompts through and only record them instead, set ZNXR_PROMPT_MODE=warn (that is an audit trail, not protection).");
  return lines.join("\n");
}
async function main() {
  const { data: raw, timedOut } = await readStdin();
  if (timedOut) {
    failOpen(`stdin read timed out (>${STDIN_TIMEOUT_MS / 1e3}s)`);
    return;
  }
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    failOpen("stdin payload was not valid JSON");
    return;
  }
  const prompt = typeof payload?.prompt === "string" ? payload.prompt : "";
  if (!prompt) return allow();
  const session = payload.session_id || payload.sessionId || void 0;
  const cwd = payload.cwd || "";
  const project = cwd ? path3.basename(cwd) : void 0;
  const matches = findSecrets(prompt);
  if (matches.length === 0) return allow();
  const caught = [];
  let out = "";
  let cursor = 0;
  let unsealed = 0;
  for (const m of matches) {
    const preview = maskSecret(m.value);
    let token = "";
    try {
      token = issue(m.value, m.type, intendedHost(prompt, m), {
        preview,
        secretLength: m.value.length,
        caughtVia: "UserPromptSubmit",
        field: "prompt",
        project
      });
    } catch {
      token = "";
    }
    if (!token) {
      unsealed++;
      continue;
    }
    out += prompt.slice(cursor, m.start) + token;
    cursor = m.end;
    caught.push({ type: m.type, token, preview });
    try {
      append(newEvent({
        event: "PROMPT_INTERCEPTED",
        tool: "UserPromptSubmit",
        secretType: m.type,
        token,
        preview,
        secretLength: m.value.length,
        field: "prompt",
        project,
        session,
        surface: "cli"
      }));
    } catch {
    }
  }
  out += prompt.slice(cursor);
  if (unsealed > 0) {
    if (MODE === "warn") {
      failOpen("secrets detected in the prompt but the vault could not seal them");
      return;
    }
    blockUnsealed(matches.length);
    return;
  }
  if (MODE === "warn") {
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "UserPromptSubmit",
        additionalContext: `Zenux: this message contains ${caught.length} real credential(s), now vaulted as ${caught.map((c) => c.token).join(", ")}. Use the token(s), never the raw value, and do not repeat the raw value back in any tool call or reply.`
      },
      systemMessage: `Zenux vaulted ${caught.length} credential(s) from your message but did NOT block it (ZNXR_PROMPT_MODE=warn) \u2014 the model has read them.`
    }));
    return;
  }
  const savedPath = saveTokenizedPrompt(out);
  process.stdout.write(JSON.stringify({ decision: "block", reason: buildRefusal(caught, savedPath) }));
}
main().catch((err) => {
  failOpen(`prompt hook threw: ${err?.name || "error"}`);
});
