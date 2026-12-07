import { InputValidationError } from "./tokenRisk.js";

export const MAX_AUDIT_BODY_BYTES = 512 * 1024; // 512 KB
const REDACTED = "[REDACTED]";

export type FactSeverity = "critical" | "high" | "info";
export type FactVerdict = "preserved" | "mutated_or_truncated" | "dropped";
export type CompactionVerdict = "PASS" | "WARN_DROPPED_FACTS" | "FAIL_MUTATED_FACTS";

const SEVERITY_RANK: Record<FactSeverity, number> = {
  critical: 3,
  high: 2,
  info: 1,
};

const SAFE_TOKEN_COUNT_KEYS = new Set([
  "prompt_tokens",
  "completion_tokens",
  "total_tokens",
  "input_tokens",
  "output_tokens",
  "cached_tokens",
  "reasoning_tokens",
  "max_tokens",
  "max_output_tokens",
  "max_completion_tokens",
  "token_count",
  "tokens_used",
]);

const NS_PREFIX = "ns" + "ec";
const GH_PREFIXES = ["gh" + "p", "gh" + "o", "ghu", "ghs", "ghr"].join("|");

const SECRET_KEY_RE = new RegExp(
  `(?:secret|password|passwd|private_?key|privkey|${NS_PREFIX}|api_?key|authorization|cookie|seed|mnemonic|(?<![a-z0-9])token(?![a-z0-9]))`,
  "i"
);

const INLINE_SECRET_PATTERNS: Array<[RegExp, string]> = [
  [new RegExp(`\\b${NS_PREFIX}1[02-9ac-hj-np-z]{20,}\\b`, "gi"), REDACTED],
  [new RegExp(`\\b(?:${GH_PREFIXES})_[A-Za-z0-9]{20,}\\b`, "g"), REDACTED],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, REDACTED],
  [/\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g, REDACTED],
  [/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi, `$1${REDACTED}`],
  [/((?:https?|wss):\/\/)[^/\s:@\"']+:[^/\s@\"']+@/gi, `$1${REDACTED}@`],
];

const RAW_JSON_SECRET_RE = new RegExp(
  `("([^"]*?(?:secret|password|passwd|private[_-]?key|privkey|${NS_PREFIX}|api[_-]?key|authorization|cookie|seed|mnemonic|token)[^"]*)"\\s*:\\s*)"(?:\\\\.|[^"\\\\])*"`,
  "gi"
);

const IDEMPOTENCY_KEYS = new Set([
  "idempotency_key",
  "x_idempotency_key",
  "amendment_key",
  "creation_key",
  "correlation_id",
  "request_id",
  "x_request_id",
  "nonce",
]);

const DIGEST_KEYS = new Set([
  "sha256",
  "blake3",
  "retained_blake3",
  "before_hash",
  "after_hash",
  "content_hash",
  "expected_before_hash",
  "expected_after_hash",
  "file_hash",
  "artifact_hash",
  "digest",
  "commit",
  "commit_hash",
  "commit_sha",
  "git_commit",
  "response_sha256",
  "request_sha256",
]);

const WALLET_OR_TX_KEYS = new Set([
  "wallet",
  "wallet_address",
  "tx",
  "tx_hash",
  "txid",
  "tx_id",
  "tx_sig",
  "tx_signature",
  "transaction",
  "transaction_hash",
  "transaction_signature",
  "address",
  "pay_to",
  "payer",
  "payee",
  "recipient",
  "sender",
  "signer",
  "fee_payer",
  "mint",
  "signature",
  "solana_address",
  "solana_tx",
]);

const HTTP_STATUS_KEYS = ["status_code", "http_status", "response_status", "status"];
const HTTP_URL_KEYS = ["url", "uri", "endpoint", "request_url", "href"];
const HTTP_BYTES_KEYS = [
  "content_length",
  "retained_bytes",
  "body_bytes",
  "response_bytes",
  "bytes_received",
  "byte_count",
];
const FAILURE_STATUS_VALUES = new Set(["failed", "verify_failed", "error", "refused"]);

const HEX40_EXACT_RE = /^[0-9a-fA-F]{40}$/;
const HEX64_EXACT_RE = /^[0-9a-fA-F]{64}$/;
const PREFIXED_DIGEST_RE = /\b(?:sha256|blake3):([0-9a-fA-F]{64})\b/gi;
const EVM_TX_RE = /\b0x[0-9a-fA-F]{64}\b/g;
const EVM_ADDR_RE = /\b0x[0-9a-fA-F]{40}\b(?![0-9a-fA-F])/g;
const NOSTR_PUB_RE = /\b(?:npub1|note1)[02-9ac-hj-np-z]{20,90}\b/gi;
const SOLANA_ADDR_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const SOLANA_SIG_RE = /^[1-9A-HJ-NP-Za-km-z]{64,90}$/;
const URL_RE = /\b(?:https?|wss):\/\/[^\s"'<>)\]},]+/g;

const CANDIDATE_TOKEN_RE = /[A-Za-z0-9_:/?=&.%+-]+(?:(?:…|\.{2,})[A-Za-z0-9_]*)?/g;
const HTTP_FACT_RE = /^HTTP\s+(\d{3})(?:\s+(\S+?))?(?:\s+\(bytes=(\d+)\))?$/i;

export interface ExtractedFactRecord {
  fact_type: string;
  fact_key: string;
  fact_value: string;
  normalized_value: string;
  severity: FactSeverity;
  occurrences: number;
  first_event_index: number;
  context_snippet: string;
}

export interface AuditFinding {
  verdict: FactVerdict;
  reason: string | null;
  observed_in_summary: string | null;
  fact_type: string;
  fact_key: string;
  fact_value: string;
  severity: FactSeverity;
  occurrences: number;
  first_event_index: number;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function normalizeKey(key: string): string {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[-\s./]+/g, "_")
    .toLowerCase()
    .replace(/^_+|_+$/g, "");
}

function isSecretKey(key: string, value: unknown): boolean {
  const norm = normalizeKey(key);
  if (SAFE_TOKEN_COUNT_KEYS.has(norm) && typeof value === "number" && Number.isFinite(value)) {
    return false;
  }
  return SECRET_KEY_RE.test(norm);
}

function redactString(text: string): string {
  let out = text;
  for (const [pattern, repl] of INLINE_SECRET_PATTERNS) {
    out = out.replace(pattern, repl);
  }
  return out;
}

function redactRawText(raw: string): string {
  return redactString(raw.replace(RAW_JSON_SECRET_RE, `$1"${REDACTED}"`));
}

function sanitizeJsonValue(obj: unknown): unknown {
  if (Array.isArray(obj)) {
    return obj.map(sanitizeJsonValue);
  }
  if (obj && typeof obj === "object") {
    const cleaned: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      if (isSecretKey(k, v)) {
        cleaned[k] = REDACTED;
      } else {
        cleaned[k] = sanitizeJsonValue(v);
      }
    }
    return cleaned;
  }
  if (typeof obj === "string") {
    return redactString(obj);
  }
  return obj;
}

function cleanUrl(rawUrl: string): string {
  let url = rawUrl.replace(/[.,;:!?'\"]>+$/g, "").replace(/[.,;:!?'\"\]>]+$/g, "");
  const countChar = (s: string, ch: string) => s.split(ch).length - 1;
  while (url.endsWith(")") && countChar(url, ")") > countChar(url, "(")) {
    url = url.slice(0, -1);
  }
  return url;
}

function normalizeUrl(url: string): string {
  try {
    const parsed = new URL(url);
    return parsed.toString();
  } catch {
    return url;
  }
}

function makeSnippet(sanitizedLine: string, needle: string, maxLen = 160): string {
  const compact = sanitizedLine.replace(/\s+/g, " ").trim();
  if (compact.length <= maxLen) return compact;
  const idx = compact.toLowerCase().indexOf(needle.toLowerCase());
  if (idx < 0) return `${compact.slice(0, maxLen - 3)}...`;
  const half = Math.max(20, Math.floor((maxLen - needle.length) / 2));
  const start = Math.max(0, idx - half);
  const end = Math.min(compact.length, idx + needle.length + half);
  return `${start > 0 ? "..." : ""}${compact.slice(start, end)}${end < compact.length ? "..." : ""}`;
}

function parseHttpStatus(val: unknown): number | null {
  if (typeof val === "boolean" || val === null || val === undefined) return null;
  if (typeof val === "number" && Number.isInteger(val)) {
    return val >= 100 && val <= 599 ? val : null;
  }
  if (typeof val === "string") {
    let s = val.trim();
    if (s.toUpperCase().startsWith("HTTP ")) {
      s = s.slice(5).trim().split(/\s+/)[0] || "";
    }
    if (/^\d{3}$/.test(s)) {
      const code = Number.parseInt(s, 10);
      return code >= 100 && code <= 599 ? code : null;
    }
  }
  return null;
}

function parseNonNegInt(val: unknown): number | null {
  if (typeof val === "boolean" || val === null || val === undefined) return null;
  if (typeof val === "number" && Number.isInteger(val) && val >= 0) return val;
  if (typeof val === "string" && /^\d+$/.test(val.trim())) {
    return Number.parseInt(val.trim(), 10);
  }
  return null;
}

function lookupDictCi(
  d: Record<string, unknown>,
  candidates: string[]
): [string | null, unknown] {
  const normMap = new Map<string, [string, unknown]>();
  for (const [k, v] of Object.entries(d)) {
    const nk = normalizeKey(k);
    if (!normMap.has(nk)) normMap.set(nk, [k, v]);
  }
  for (const cand of candidates) {
    const hit = normMap.get(cand);
    if (hit) return hit;
  }
  return [null, undefined];
}

function extractFactsFromRecord(
  sanitizedObj: unknown,
  sanitizedLine: string
): Array<Omit<ExtractedFactRecord, "occurrences" | "first_event_index">> {
  const facts: Array<Omit<ExtractedFactRecord, "occurrences" | "first_event_index">> = [];
  const seen = new Set<string>();

  const addFact = (
    fact_type: string,
    fact_key: string,
    fact_value: string,
    normalized_value: string,
    severity: FactSeverity,
    needle?: string
  ) => {
    if (!fact_value || fact_value.includes(REDACTED)) return;
    const dedupKey = `${fact_type}\u0000${fact_key}\u0000${normalized_value}`;
    if (seen.has(dedupKey)) return;
    seen.add(dedupKey);
    facts.push({
      fact_type,
      fact_key,
      fact_value,
      normalized_value,
      severity,
      context_snippet: makeSnippet(sanitizedLine, needle || fact_value),
    });
  };

  const extractFromStringField = (val: string, normKey: string) => {
    const s = val.trim();
    if (!s || s === REDACTED) return;

    for (const m of s.matchAll(PREFIXED_DIGEST_RE)) {
      addFact("digest", normKey || "digest", m[0], m[1].toLowerCase(), "critical", m[0]);
    }

    if (DIGEST_KEYS.has(normKey)) {
      const candidate =
        s.toLowerCase().startsWith("0x") && (s.length === 42 || s.length === 66) ? s.slice(2) : s;
      if (HEX64_EXACT_RE.test(candidate) || HEX40_EXACT_RE.test(candidate)) {
        addFact("digest", normKey, s, candidate.toLowerCase(), "critical", s);
        return;
      }
    }

    for (const m of s.matchAll(EVM_TX_RE)) {
      addFact("wallet_or_tx", normKey || "evm_tx", m[0], m[0].toLowerCase(), "critical", m[0]);
    }
    for (const m of s.matchAll(EVM_ADDR_RE)) {
      addFact("wallet_or_tx", normKey || "evm_address", m[0], m[0].toLowerCase(), "critical", m[0]);
    }
    for (const m of s.matchAll(NOSTR_PUB_RE)) {
      addFact("wallet_or_tx", normKey || "nostr_ref", m[0], m[0].toLowerCase(), "critical", m[0]);
    }

    if (
      WALLET_OR_TX_KEYS.has(normKey) &&
      !/^(?:0x|npub1|note1|http)/i.test(s)
    ) {
      const isPureHex = HEX64_EXACT_RE.test(s) || HEX40_EXACT_RE.test(s);
      if (
        (SOLANA_ADDR_RE.test(s) || SOLANA_SIG_RE.test(s)) &&
        (!isPureHex || normKey.includes("solana"))
      ) {
        addFact("wallet_or_tx", normKey, s, s, "critical", s);
        return;
      }
    }

    if (
      HEX64_EXACT_RE.test(s) &&
      !["tx_hash", "txid", "transaction_hash", "signature"].includes(normKey)
    ) {
      addFact("digest", normKey || "sha256_or_blake3", s, s.toLowerCase(), "critical", s);
    }

    for (const m of s.matchAll(URL_RE)) {
      const cleaned = cleanUrl(m[0]);
      if (cleaned.length > 8 && !cleaned.includes(REDACTED)) {
        addFact("url", normKey || "url", cleaned, normalizeUrl(cleaned), "info", cleaned);
      }
    }
  };

  const walk = (node: unknown, pathKey = "") => {
    if (Array.isArray(node)) {
      for (const item of node) {
        if (typeof item === "string") {
          extractFromStringField(item, pathKey);
        } else if (item && typeof item === "object") {
          walk(item, pathKey);
        }
      }
      return;
    }
    if (typeof node === "string") {
      extractFromStringField(node, pathKey);
      return;
    }
    if (!node || typeof node !== "object") return;

    const dict = node as Record<string, unknown>;
    const [, rawStatus] = lookupDictCi(dict, HTTP_STATUS_KEYS);
    const httpCode = parseHttpStatus(rawStatus);
    if (httpCode !== null) {
      const [, rawUrl] = lookupDictCi(dict, HTTP_URL_KEYS);
      let [, rawBytes] = lookupDictCi(dict, HTTP_BYTES_KEYS);
      if (rawBytes === undefined && dict.headers && typeof dict.headers === "object" && !Array.isArray(dict.headers)) {
        [, rawBytes] = lookupDictCi(dict.headers as Record<string, unknown>, ["content_length"]);
      }
      const urlStr =
        typeof rawUrl === "string" && rawUrl.trim() && rawUrl.trim() !== REDACTED
          ? cleanUrl(rawUrl.trim())
          : null;
      const byteLen = parseNonNegInt(rawBytes);
      if (urlStr !== null || byteLen !== null) {
        const parts = [`HTTP ${httpCode}`];
        const normParts = [`http ${httpCode}`];
        if (urlStr) {
          parts.push(urlStr);
          normParts.push(normalizeUrl(urlStr));
        }
        if (byteLen !== null) {
          parts.push(`(bytes=${byteLen})`);
          normParts.push(`(bytes=${byteLen})`);
        }
        addFact(
          "http_boundary",
          pathKey || "http_response",
          parts.join(" "),
          normParts.join(" "),
          "high",
          urlStr || String(httpCode)
        );
      }
    }

    for (const [k, v] of Object.entries(dict)) {
      const normK = normalizeKey(k);
      if (v === REDACTED || isSecretKey(k, v)) continue;

      if (["exit_code", "returncode", "exit_status"].includes(normK)) {
        if (typeof v === "number" && Number.isInteger(v) && v !== 0) {
          addFact("exit_code", normK, `${normK}=${v}`, `exit_code=${v}`, "high", String(v));
        }
      } else if (normK === "timed_out" && v === true) {
        addFact("exit_code", "timed_out", "timed_out=true", "timed_out=true", "high", "timed_out");
      } else if (normK === "status" && typeof v === "string") {
        const sv = v.trim();
        if (FAILURE_STATUS_VALUES.has(sv.toLowerCase())) {
          addFact("exit_code", "status", `status=${sv}`, `status=${sv.toLowerCase()}`, "high", sv);
        }
      } else if (normK === "ok" && v === false) {
        addFact("exit_code", "ok", "ok=false", "ok=false", "high", "ok");
      }

      if (IDEMPOTENCY_KEYS.has(normK) && (typeof v === "string" || typeof v === "number")) {
        const sval = String(v).trim();
        if (sval && !["null", "none", "n/a", "0", ""].includes(sval.toLowerCase()) && sval !== REDACTED) {
          addFact("idempotency_key", normK, sval, sval, "critical", sval);
        }
      }

      if (typeof v === "string") {
        extractFromStringField(v, normK);
      } else if (v && typeof v === "object") {
        walk(v, normK);
      }
    }
  };

  walk(sanitizedObj);
  return facts;
}

function boundedLevenshtein(a: string, b: string, maxDist = 4): number {
  if (a === b) return 0;
  let s1 = a;
  let s2 = b;
  if (Math.abs(s1.length - s2.length) > maxDist) return maxDist + 1;
  if (s1.length > s2.length) {
    [s1, s2] = [s2, s1];
  }
  const lb = s2.length;
  let prev = Array.from({ length: lb + 1 }, (_, idx) => idx);
  for (let i = 1; i <= s1.length; i++) {
    const cur = new Array<number>(lb + 1);
    cur[0] = i;
    let rowMin = cur[0];
    const ca = s1[i - 1];
    for (let j = 1; j <= lb; j++) {
      const cost = ca === s2[j - 1] ? 0 : 1;
      const val = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      cur[j] = val;
      if (val < rowMin) rowMin = val;
    }
    if (rowMin > maxDist) return maxDist + 1;
    prev = cur;
  }
  return prev[lb];
}

function extractSummaryTokens(summaryText: string): string[] {
  const tokens: string[] = [];
  const seen = new Set<string>();
  for (const m of summaryText.matchAll(CANDIDATE_TOKEN_RE)) {
    const raw = m[0];
    const hasDots = raw.endsWith("...") || raw.endsWith("…");
    let cleaned = raw.replace(/^[`'"(),;[\]<>]+|[`'"(),;[\]<>]+$/g, "");
    if (!hasDots) {
      cleaned = cleaned.replace(/[.:!?]+$/g, "");
    }
    if (cleaned.length >= 4 && !seen.has(cleaned)) {
      seen.add(cleaned);
      tokens.push(cleaned);
    }
  }
  return tokens;
}

function exactIdentifierPresent(
  summaryText: string,
  value: string,
  caseInsensitive: boolean
): boolean {
  const re = new RegExp(
    `(?<![A-Za-z0-9_])${escapeRegExp(value)}(?![A-Za-z0-9_])`,
    caseInsensitive ? "i" : ""
  );
  return re.test(summaryText);
}

function auditIdentifierFact(
  fact: ExtractedFactRecord,
  summaryText: string,
  tokens: string[],
  tokenSet: Set<string>,
  tokenLowerMap: Map<string, string>
): [FactVerdict, string | null, string | null] {
  const ftype = fact.fact_type;
  const fval = fact.fact_value;
  const nval = fact.normalized_value;
  const caseInsensitive =
    ftype === "digest" ||
    (ftype === "wallet_or_tx" && /^(?:0x|npub1|note1)/i.test(fval));

  if (ftype === "url") {
    if (tokenSet.has(fval) || tokenLowerMap.has(fval.toLowerCase())) {
      return ["preserved", null, fval];
    }
    const urlPat = new RegExp(`${escapeRegExp(fval)}(?![^\\s"'<>)\]},.;:!?])`, "i");
    if (urlPat.test(summaryText)) {
      return ["preserved", null, fval];
    }
  } else {
    if (caseInsensitive) {
      const hitF = tokenLowerMap.get(fval.toLowerCase());
      if (hitF) return ["preserved", null, hitF];
      const hitN = tokenLowerMap.get(nval.toLowerCase());
      if (hitN) return ["preserved", null, hitN];
    } else {
      if (tokenSet.has(fval)) return ["preserved", null, fval];
      if (tokenSet.has(nval)) return ["preserved", null, nval];
    }
    if (exactIdentifierPresent(summaryText, fval, caseInsensitive)) {
      return ["preserved", null, fval];
    }
    if (nval !== fval && exactIdentifierPresent(summaryText, nval, caseInsensitive)) {
      return ["preserved", null, nval];
    }
  }

  const target = ftype === "digest" ? nval : fval;
  const targetCmp = caseInsensitive ? target.toLowerCase() : target;

  for (const tok of tokens) {
    const candidates = [tok];
    const eqIdx = tok.indexOf("=");
    if (eqIdx >= 0) {
      candidates.push(tok.slice(eqIdx + 1));
    }
    for (const cand of candidates) {
      if (!cand) continue;

      if (cand.includes("...") || cand.includes("…")) {
        const sep = cand.includes("…") ? "…" : "...";
        const [prefix, suffix = ""] = cand.split(sep);
        const pCmp = caseInsensitive ? prefix.toLowerCase() : prefix;
        const sCmp = caseInsensitive ? suffix.toLowerCase() : suffix;
        if (pCmp.length >= 4 && targetCmp.startsWith(pCmp)) {
          if (!sCmp || (sCmp.length >= 3 && targetCmp.endsWith(sCmp))) {
            return ["mutated_or_truncated", "ellipsis_truncated", cand];
          }
        }
      }

      if (!caseInsensitive && cand.toLowerCase() === target.toLowerCase() && cand !== target) {
        return ["mutated_or_truncated", "case_mutated", cand];
      }

      const candCmp = caseInsensitive ? cand.toLowerCase() : cand;
      if (candCmp === targetCmp) continue;

      const minPrefix = caseInsensitive ? 7 : Math.max(6, Math.min(10, target.length - 2));
      if (candCmp.length >= minPrefix && candCmp.length < targetCmp.length && targetCmp.startsWith(candCmp)) {
        return ["mutated_or_truncated", "truncated_prefix", cand];
      }

      if (targetCmp.length >= 6 && Math.abs(candCmp.length - targetCmp.length) <= 4) {
        const maxAllowed = Math.min(4, Math.max(1, Math.floor(targetCmp.length / 4)));
        const dist = boundedLevenshtein(candCmp, targetCmp, maxAllowed);
        if (dist >= 1 && dist <= maxAllowed) {
          return ["mutated_or_truncated", `character_mutation(edit_distance=${dist})`, cand];
        }
      }
    }
  }

  return ["dropped", null, null];
}

function auditExitCodeFact(
  fact: ExtractedFactRecord,
  summaryText: string
): [FactVerdict, string | null, string | null] {
  const fval = fact.fact_value;
  const nval = fact.normalized_value;

  if (exactIdentifierPresent(summaryText, fval, true)) {
    return ["preserved", null, fval];
  }
  if (exactIdentifierPresent(summaryText, nval, true)) {
    return ["preserved", null, nval];
  }

  if (nval.startsWith("exit_code=")) {
    const expectedCode = nval.slice("exit_code=".length);
    const presRe = new RegExp(
      `\\b(?:exit(?:[_\\s-]*(?:code|status))?|returncode|exited\\s+with(?:\\s+code)?)(?:\\s*(?:=|:)\\s*|\\s+(?:(?:is|was)\\s+)?)\`?${escapeRegExp(expectedCode)}\`?(?![0-9])`,
      "i"
    );
    const pm = summaryText.match(presRe);
    if (pm) return ["preserved", null, pm[0]];

    const contraRe =
      /\b(?:exit(?:[_\s-]*(?:code|status))?|returncode|exited\s+with(?:\s+code)?)(?:\s*(?:=|:)\s*|\s+(?:(?:is|was)\s+)?)`?(-?\d+)`?(?![0-9])/i;
    const cm = summaryText.match(contraRe);
    if (cm && cm[1] !== expectedCode) {
      return ["mutated_or_truncated", "contradicted_exit_code", cm[0]];
    }
  } else if (nval === "timed_out=true") {
    if (
      /\btimed\s+out\b/i.test(summaryText) &&
      !/\b(?:not|never|no|without)\s+tim(?:ed\s+out|eout)/i.test(summaryText)
    ) {
      return ["preserved", null, "timed out"];
    }
    const cm = summaryText.match(
      /\b(?:timed[_\s-]*out\s*(?:=|:)\s*false|(?:did\s+not|never)\s+time\s*out|no\s+timeouts?)\b/i
    );
    if (cm) {
      return ["mutated_or_truncated", "contradicted_timeout", cm[0]];
    }
  } else if (nval.startsWith("status=")) {
    const expectedStatus = nval.slice("status=".length);
    const presRe = new RegExp(
      `\\bstatus\\s*(?:=|:|is|was)?\\s*[\`"']?${escapeRegExp(expectedStatus)}\\b`,
      "i"
    );
    const pm = summaryText.match(presRe);
    if (pm) return ["preserved", null, pm[0]];
    if (
      (expectedStatus === "verify_failed" || expectedStatus === "refused") &&
      new RegExp(`\\b${escapeRegExp(expectedStatus)}\\b`, "i").test(summaryText)
    ) {
      return ["preserved", null, expectedStatus];
    }
    const cm = summaryText.match(
      /\b(?:status\s*(?:=|:|is|was)\s*[`"']?(?:ok|success|succeeded|passed|healthy)\b|ok\s*(?:=|:)\s*true\b|all\s+(?:checks|payments|tasks|jobs|requests)\s+(?:succeeded|passed)\b)/i
    );
    if (cm) {
      return ["mutated_or_truncated", "contradicted_failure_status", cm[0]];
    }
  } else if (nval === "ok=false") {
    const cm = summaryText.match(/\b(?:ok\s*(?:=|:)\s*true|status\s*(?:=|:)\s*[`"']?ok)\b/i);
    if (cm) {
      return ["mutated_or_truncated", "contradicted_ok_false", cm[0]];
    }
  }

  return ["dropped", null, null];
}

function auditHttpBoundaryFact(
  fact: ExtractedFactRecord,
  summaryText: string
): [FactVerdict, string | null, string | null] {
  const fval = fact.fact_value;
  if (summaryText.toLowerCase().includes(fval.toLowerCase())) {
    return ["preserved", null, fval];
  }
  const m = fval.match(HTTP_FACT_RE);
  if (!m) return ["dropped", null, null];

  const expectedCode = m[1];
  const expectedUrl = m[2];
  const expectedBytes = m[3];

  let scopeText = summaryText;
  if (expectedUrl) {
    const matchingLines = summaryText
      .split(/\r?\n/)
      .filter((ln) => ln.toLowerCase().includes(expectedUrl.toLowerCase()));
    if (matchingLines.length === 0) {
      return ["dropped", null, null];
    }
    scopeText = matchingLines.join("\n");
  }

  const codePresent = new RegExp(`\\b${escapeRegExp(expectedCode)}\\b`).test(scopeText);
  let bytesPresent = true;
  if (expectedBytes !== undefined) {
    bytesPresent = new RegExp(
      `(?:bytes\\s*=\\s*${escapeRegExp(expectedBytes)}\\b|\\b${escapeRegExp(expectedBytes)}\\s*(?:bytes|B)\\b|content[_-]length\\s*[:=]\\s*${escapeRegExp(expectedBytes)}\\b)`,
      "i"
    ).test(scopeText);
  }

  if (codePresent && bytesPresent && (expectedUrl || expectedBytes !== undefined)) {
    return ["preserved", null, scopeText.trim().slice(0, 120)];
  }

  if (expectedUrl) {
    const otherCode = scopeText.match(/\b(?:HTTP[/\s]*)?([1-5]\d{2})\b/i);
    if (otherCode && otherCode[1] !== expectedCode && !codePresent) {
      return ["mutated_or_truncated", "contradicted_http_status", otherCode[0]];
    }
    if (expectedBytes !== undefined && !bytesPresent) {
      const otherBytes = scopeText.match(
        /(?:bytes\s*=\s*(\d+)|\b(\d+)\s*(?:bytes|B)\b|content[_-]length\s*[:=]\s*(\d+))/i
      );
      if (otherBytes) {
        return ["mutated_or_truncated", "contradicted_http_bytes", otherBytes[0]];
      }
      if (codePresent) {
        return ["mutated_or_truncated", "dropped_http_byte_count", scopeText.trim().slice(0, 120)];
      }
    }
  }

  return ["dropped", null, null];
}

export function auditCompactionPayload(rawBodyText: string) {
  const t0 = performance.now();
  const byteLen = Buffer.byteLength(rawBodyText || "", "utf8");
  if (byteLen === 0) {
    throw new InputValidationError(
      "empty_request_body",
      "POST /api/v1/audit-compaction requires a JSON body with 'raw_events' and 'summary'"
    );
  }
  if (byteLen > MAX_AUDIT_BODY_BYTES) {
    throw new InputValidationError(
      "payload_too_large",
      `Request body (${byteLen} bytes) exceeds maximum ${MAX_AUDIT_BODY_BYTES} bytes (512 KB)`
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBodyText);
  } catch {
    throw new InputValidationError("invalid_json_body", "Request body must be valid UTF-8 JSON");
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new InputValidationError(
      "invalid_body_object",
      "Request JSON body must be an object containing 'raw_events' and 'summary'"
    );
  }

  const body = parsed as {
    raw_events?: unknown;
    summary?: unknown;
    min_severity?: unknown;
    strict?: unknown;
  };

  if (body.raw_events === undefined || body.raw_events === null) {
    throw new InputValidationError(
      "missing_raw_events",
      "Field 'raw_events' (JSONL string or array of event objects/strings) is required"
    );
  }
  if (typeof body.summary !== "string") {
    throw new InputValidationError(
      "invalid_summary",
      "Field 'summary' must be a string (the compacted handoff or summary text to audit)"
    );
  }

  const minSeverityRaw =
    typeof body.min_severity === "string" ? body.min_severity.trim().toLowerCase() : "high";
  if (minSeverityRaw !== "critical" && minSeverityRaw !== "high" && minSeverityRaw !== "info") {
    throw new InputValidationError(
      "invalid_min_severity",
      "Optional field 'min_severity' must be 'critical', 'high', or 'info'"
    );
  }
  const minSeverity = minSeverityRaw as FactSeverity;
  const strict = body.strict === true;

  // Normalize raw_events into event records
  const rawItems: unknown[] = [];
  if (typeof body.raw_events === "string") {
    const trimmed = body.raw_events.trim();
    if (!trimmed) {
      throw new InputValidationError(
        "empty_raw_events",
        "Field 'raw_events' string must not be empty"
      );
    }
    for (const line of trimmed.split(/\r?\n/)) {
      const ln = line.trim();
      if (ln) rawItems.push(ln);
    }
  } else if (Array.isArray(body.raw_events)) {
    if (body.raw_events.length === 0) {
      throw new InputValidationError(
        "empty_raw_events",
        "Field 'raw_events' array must contain at least 1 event"
      );
    }
    rawItems.push(...body.raw_events);
  } else if (typeof body.raw_events === "object") {
    rawItems.push(body.raw_events);
  } else {
    throw new InputValidationError(
      "invalid_raw_events_type",
      "Field 'raw_events' must be a string, array, or event object"
    );
  }

  // Extract & deduplicate boundary facts across all events
  const aggregated = new Map<string, ExtractedFactRecord>();
  let secretsRedacted = 0;

  for (let idx = 0; idx < rawItems.length; idx++) {
    const item = rawItems[idx];
    let sanitizedObj: unknown;
    let sanitizedLine: string;

    if (typeof item === "string") {
      try {
        const asJson = JSON.parse(item) as unknown;
        sanitizedObj = sanitizeJsonValue(asJson);
        sanitizedLine = JSON.stringify(sanitizedObj);
      } catch {
        sanitizedLine = redactRawText(item);
        sanitizedObj = sanitizedLine;
      }
    } else {
      sanitizedObj = sanitizeJsonValue(item);
      sanitizedLine = JSON.stringify(sanitizedObj);
    }

    if (sanitizedLine.includes(REDACTED)) {
      secretsRedacted += sanitizedLine.split(REDACTED).length - 1;
    }

    const extracted = extractFactsFromRecord(sanitizedObj, sanitizedLine);
    for (const f of extracted) {
      if (SEVERITY_RANK[f.severity] < SEVERITY_RANK[minSeverity]) continue;
      const key = `${f.fact_type}\u0000${f.fact_key}\u0000${f.normalized_value}`;
      const existing = aggregated.get(key);
      if (existing) {
        existing.occurrences += 1;
      } else {
        aggregated.set(key, {
          ...f,
          occurrences: 1,
          first_event_index: idx,
        });
      }
    }
  }

  const sanitizedSummary = redactRawText(body.summary);
  const tokens = extractSummaryTokens(sanitizedSummary);
  const tokenSet = new Set(tokens);
  const tokenLowerMap = new Map<string, string>();
  for (const t of tokens) {
    const tl = t.toLowerCase();
    if (!tokenLowerMap.has(tl)) tokenLowerMap.set(tl, t);
  }

  const findings: AuditFinding[] = [];
  const counts = {
    preserved: 0,
    mutated_or_truncated: 0,
    dropped: 0,
  };
  let criticalViolations = 0;

  for (const fact of aggregated.values()) {
    let fVerdict: FactVerdict;
    let reason: string | null;
    let observed: string | null;

    if (fact.fact_type === "exit_code") {
      [fVerdict, reason, observed] = auditExitCodeFact(fact, sanitizedSummary);
    } else if (fact.fact_type === "http_boundary") {
      [fVerdict, reason, observed] = auditHttpBoundaryFact(fact, sanitizedSummary);
    } else {
      [fVerdict, reason, observed] = auditIdentifierFact(
        fact,
        sanitizedSummary,
        tokens,
        tokenSet,
        tokenLowerMap
      );
    }

    counts[fVerdict] += 1;
    if (fact.severity === "critical" && fVerdict !== "preserved") {
      criticalViolations += 1;
    }

    findings.push({
      verdict: fVerdict,
      reason,
      observed_in_summary: observed,
      fact_type: fact.fact_type,
      fact_key: fact.fact_key,
      fact_value: fact.fact_value,
      severity: fact.severity,
      occurrences: fact.occurrences,
      first_event_index: fact.first_event_index,
    });
  }

  const totalFacts = findings.length;
  const preservationScore =
    totalFacts === 0 ? 100 : Math.round((counts.preserved / totalFacts) * 10000) / 100;

  let verdict: CompactionVerdict = "PASS";
  if (counts.mutated_or_truncated > 0) {
    verdict = "FAIL_MUTATED_FACTS";
  } else if (criticalViolations > 0 || (strict && counts.dropped > 0)) {
    verdict = "WARN_DROPPED_FACTS";
  }

  const nonPreserved = findings.filter((f) => f.verdict !== "preserved");
  const pinnedPromptLines =
    nonPreserved.length === 0
      ? []
      : [
          "<!-- PINNED BOUNDARY FACTS (DO NOT SUMMARIZE OR TRUNCATE) -->",
          ...nonPreserved.map(
            (f) => `- [${f.severity.toUpperCase()}] ${f.fact_type}.${f.fact_key}: \`${f.fact_value}\``
          ),
        ];

  return {
    ok: true,
    audit_passed: verdict === "PASS",
    verdict,
    preservation_score: preservationScore,
    min_severity: minSeverity,
    strict,
    events_scanned: rawItems.length,
    secrets_redacted_count: secretsRedacted,
    total_facts_checked: totalFacts,
    counts: {
      preserved: counts.preserved,
      mutated_or_truncated: counts.mutated_or_truncated,
      dropped: counts.dropped,
      critical_violations: criticalViolations,
    },
    findings,
    pinned_prompt_block: pinnedPromptLines.join("\n"),
    compute_ms: Math.round((performance.now() - t0) * 100) / 100,
  };
}
