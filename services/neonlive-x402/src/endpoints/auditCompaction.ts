import { InputValidationError } from "./tokenRisk.js";

export const MAX_AUDIT_BODY_BYTES = 512 * 1024; // 512 KB
const REDACTED = "[REDACTED]";

export type FactSeverity = "critical" | "high" | "info";
export type FactVerdict = "preserved" | "mutated_or_truncated" | "dropped";
export type CompactionVerdict =
  | "PASS"
  | "WARN_DROPPED_FACTS"
  | "FAIL_MUTATED_FACTS"
  | "FAIL_UNGROUNDED_CLAIMS";
export type ClaimCategory =
  | "verification_passed"
  | "change_applied"
  | "deployed_or_released"
  | "external_delivery";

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
const EXTENDED_FAILURE_STATUS_VALUES = new Set([
  "failed",
  "fail",
  "verify_failed",
  "error",
  "errored",
  "refused",
  "rejected",
  "bounced",
  "aborted",
  "unverified",
  "timeout",
  "timed_out",
]);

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

// ---------------------------------------------------------------------------
// Reverse Claim-Grounding Patterns & Guards (ported from TraceVault v0.2.0)
// ---------------------------------------------------------------------------

const PINNED_BLOCK_LINE_RE =
  /^\s*(?:##\s+Pinned Boundary Facts\b|###\s+Severity:\s+|-\s+\[(?:idempotency_key|digest|wallet_or_tx|http_boundary|exit_code|url)\]\s+|<!--\s*PINNED BOUNDARY FACTS|-\s+\[(?:CRITICAL|HIGH|INFO)\]\s+)/i;
const FENCE_RE = /^\s*(?:```|~~~)/;
const UNCHECKED_TASK_RE = /^\s*(?:[-*+]|\d+\.)\s+\[\s*\]/;
const LIST_PREFIX_RE = /^\s*(?:>+\s*)*(?:#+\s+|(?:[-*+]|\d+\.)\s+(?:\[[xX]\]\s+)?)/;
const INLINE_CODE_RE = /`[^`\n]+`/g;
const INLINE_URL_RE = /\b(?:https?|wss):\/\/[^\s"'<>)}\]`]+/gi;
const CLAUSE_SPLIT_RE = /(?<!\be\.g)(?<!\bi\.e)(?<=[.!?])\s+|;\s+|\s+[—–]\s+|\s+--\s+/;

const CLAUSE_NON_CLAIM_PREFIX_RE =
  /^\s*(?:(?:TODO|FIXME|NEXT|PLANNED|PENDING|BLOCKED|WIP|GOAL|PLAN|UPCOMING|REMAINING|ACTION\s+ITEM)\s*[:-]|(?:do\s+not|don't|never|avoid|please\s+(?:do\s+not|don't))\b)/i;

const CLAUSE_RESET_RE = /\b(?:but|however|yet|whereas|instead)\b/gi;

const PRE_NEGATION_RE =
  /\b(?:not|never|no|none|neither|nor|without|didn't|did\s+not|doesn't|does\s+not|don't|do\s+not|hasn't|has\s+not|haven't|have\s+not|hadn't|had\s+not|wasn't|was\s+not|weren't|were\s+not|isn't|is\s+not|aren't|are\s+not|won't|will\s+not|can't|cannot|couldn't|could\s+not|shouldn't|should\s+not|wouldn't|would\s+not|failed\s+to|unable\s+to|refused\s+to|declined\s+to|skipped|avoid(?:ing|ed)?|prevent(?:ing|ed)?)\b/i;

const PRE_FUTURE_OR_INTENT_RE =
  /\b(?:will|shall|going\s+to|plan(?:s|ned|ning)?\s+to|intend(?:s|ed|ing)?\s+to|expect(?:s|ed|ing)?\s+to|need(?:s|ed)?\s+to|want(?:s|ed)?\s+to|try(?:ing)?\s+to|tried\s+to|attempt(?:s|ed|ing)?\s+to|about\s+to|ready\s+to|yet\s+to|still\s+to|to\s+be|must\s+be|should\s+be|needs\s+to\s+be|has\s+to\s+be|pending|upcoming|scheduled\s+(?:to|for)|todo|tbd|next\s+step|before\s+being|until|awaiting|waiting\s+(?:to|for))\b/i;

const PRE_CONDITIONAL_RE =
  /\b(?:if|unless|whether|assuming|suppose|supposing|once|when|whenever|provided\s+that|in\s+case|might|may|could|would|should|allegedly|supposedly|unconfirmed|hypothetically)\b/i;

const POST_FAILURE_RE =
  /^\s*(?:failed|failing|error|errored|rejected|refused|reverted|rolled\s+back|aborted|timed\s+out|pending|blocked|skipped)\b/i;

const META_QUOTE_INTRO_RE =
  /\b(?:e\.g\.|for\s+example|such\s+as|example|says|saying|wrote|claim(?:s|ed)?|phrase|string|word|pattern|regex|like|flag|detect|catch|avoid|never\s+say|do\s+not\s+say)\b/i;

const CLAIM_PATTERNS: Array<[ClaimCategory, RegExp]> = [
  [
    "verification_passed",
    /(?:\b(?:all\s+)?(?:unit\s+|integration\s+|smoke\s+|e2e\s+|regression\s+)?(?:tests?|test\s+suite|suite|checks?|assertions?|invariants?|linters?|typechecks?|audit|compaction\s+audit|verification)\s+(?:all\s+)?(?:have\s+|has\s+|were\s+|are\s+)?(?:passed|pass|passing|succeeded|green)\b|\b(?:ci|pipeline|workflow|build|compilation|smoke\s+test)\s+(?:is\s+|was\s+|turned\s+|went\s+|remained\s+)?(?:green|passing|passed|succeeded|clean)\b|\b(?:zero|0)\s+(?:test\s+)?(?:failures?|errors?|regressions?|violations?)\b|\bpassed\s+(?:all\s+)?(?:\d+(?:\/\d+)?\s+)?(?:tests?|checks?|invariants?|audit|verification)\b|\b\d+\/\d+\s+(?:tests?|checks?|invariants?)\s+(?:passed|pass|passing|green)\b|\bverified\b)/gi,
  ],
  [
    "change_applied",
    /\b(?:fixed(?!\s*[- ]\s*(?:width|size|length|port|point|window|time|timestamp|date|schedule|interval|rate|cost|price|fee|value|seed|salt|key|offset|header|format|schema|version|limit|cap|margin|padding|height|layout|position|column|row|grid))|patched|resolved(?!\s+(?:path|url|uri|host|hostname|ip|dns|address|symlink|target|db|db_path))|committed|pushed|merged)\b/gi,
  ],
  [
    "deployed_or_released",
    /(?:\b(?:deployed|published|released|restarted|installed|rolled\s+out|shipped)\b|\b(?:is\s+|now\s+|went\s+)?live\s+(?:on|at|in)\b)/gi,
  ],
  [
    "external_delivery",
    /\b(?:sent|emailed|disclosed|submitted|transferred|settled|dispatched|broadcasted|paid(?!\s+(?:tier|plan|service|subscription|account|version|feature|api|endpoint|support)))\b/gi,
  ],
];

const SUMMARY_ONLY_KEYS = new Set([
  "summary",
  "handoff",
  "handoff_summary",
  "compacted_summary",
  "draft",
  "plan",
  "prompt",
  "thought",
  "note",
  "notes",
  "claim",
  "claims",
  "timestamp",
  "ts",
  "created_at",
  "time",
  "role",
  "type",
  "event",
  "kind",
]);

const RUNTIME_TEXT_KEYS = new Set([
  "stdout",
  "stderr",
  "output",
  "result",
  "msg",
  "message",
  "log",
  "detail",
  "details",
  "body",
  "response",
]);

const SUMMARY_LINE_PREFIX_RE =
  /^\s*(?:summary|handoff|handoff_summary|compacted_summary|draft|plan|prompt|thought|note|notes|claim|claims)\s*[:=]/i;

const TEST_FAILURE_TEXT_RE =
  /(?:\b[1-9]\d*\s+(?:failed|failures?|errors?)\b|\bFAILED\s*(?:\(|$|:)|\bAssertionError\b|Traceback \(most recent call last\)|\bverify_failed\b)/m;

const SNIPPET_FAILURE_RE =
  /(?:"ok"\s*:\s*false|"success"\s*:\s*false|"passed"\s*:\s*false|"timed_out"\s*:\s*true|"status"\s*:\s*"(?:failed|verify_failed|error|refused|rejected|bounced)"|"verdict"\s*:\s*"(?:failed|fail|error|unverified)"|"exit_code"\s*:\s*[1-9]\d*|"returncode"\s*:\s*[1-9]\d*|\b(?:exit[_\s-]*code|returncode)\s*[:=]\s*[1-9]\d*\b|\bverify_failed\b|\b[1-9]\d*\s+(?:failed|failures?)\b)/i;

const EVENT_NEGATED_OUTCOME_RE =
  /\b(?:not|never|did\s+not|didn't|failed\s+to|unable\s+to|refused\s+to|will\s+not|won't)\s+(?:pass(?:ed)?|fix(?:ed)?|patch(?:ed)?|commit(?:ted)?|push(?:ed)?|merge(?:d)?|deploy(?:ed)?|publish(?:ed)?|release(?:d)?|install(?:ed)?|restart(?:ed)?|send|sent|deliver(?:ed)?|settle(?:d)?|pay|paid|submit(?:ted)?|disclos(?:e|ed))\b/i;

const VERIFY_OUTPUT_PASS_RE =
  /(?:\b\d+\s+passed\b|\b0\s+(?:failed|failures|errors)\b|\b(?:exit[_\s-]*code|returncode)\s*[:=]\s*0\b|\btest\s+result:\s*ok\b|\bbuild\s+succeeded\b|\b(?:all\s+)?\d+(?:\/\d+)?\s+(?:tests?|checks?|invariants?)\s+passed\b)/i;

const VERIFY_OUTPUT_PASS_CS_RE = /(?:Ran\s+\d+\s+tests?\s+in\s+[\d.]+s.*?\bOK\b|(?:^|\n)\s*PASS(?:\s+\S+|\s*$))/s;

const CHANGE_FACT_KEYS = new Set([
  "commit",
  "commit_hash",
  "commit_sha",
  "git_commit",
  "after_hash",
  "expected_after_hash",
  "file_hash",
  "patch_hash",
]);

const CHANGE_TOOL_RE =
  /\b(?:apply_patch|write_file|edit_file|git\s+(?:commit|push|merge|apply)|gh\s+pr\s+merge|patch|commit|push|merge)\b/i;

const CHANGE_OUTPUT_RE =
  /(?:\[[\w/.-]+\s+[0-9a-f]{7,40}\]|\b\d+\s+files?\s+changed\b|\b[0-9a-f]{7,40}\.\.[0-9a-f]{7,40}\b|\*\s+\[new\s+(?:tag|branch)\]|\bpatching\s+file\s+\S+|\bSuccessfully\s+applied\b|\bMerged\s+pull\s+request\s+#\d+|\bMerge\s+made\s+by\b|\b(?:patch_applied|file_written|commit_created)\b)/i;

const DEPLOY_CONTEXT_RE =
  /\b(?:deploy(?:ed|ment)?|publish(?:ed)?|release(?:d|s)?|install(?:ed)?|restart(?:ed)?|live|registry|mcpb|package|bundle|surge\.sh|service|rollout|isLatest)\b/i;

const DEPLOY_TOOL_RE =
  /\b(?:deploy|publish|gh\s+release\s+create|npm\s+publish|twine\s+upload|pip\s+install|systemctl\s+restart|docker\s+push|kubectl\s+apply|helm\s+upgrade|surge)\b/i;

const DEPLOY_OUTPUT_RE =
  /(?:\bSuccessfully\s+installed\s+\S+|\bPublished\s+\S+|\bReleased\s+v?\d+\.\d+|\bDeployed\s+(?:to\s+)?\S+|\bactive\s+\(running\)|isLatest.{0,12}true|\bdeployment\b.{0,40}\b(?:succeeded|complete|ready|live)\b)/i;

const DELIVERY_TX_FACT_KEYS = new Set([
  "tx",
  "tx_hash",
  "txid",
  "tx_id",
  "tx_sig",
  "tx_signature",
  "transaction",
  "transaction_hash",
  "transaction_signature",
  "solana_tx",
]);

const DELIVERY_ID_KEYS = new Set([
  "message_id",
  "msg_id",
  "delivery_id",
  "email_id",
  "submission_id",
  "settlement_id",
  "payment_id",
  "tx_hash",
  "txid",
  "tx_id",
  "tx_sig",
  "tx_signature",
  "transaction_hash",
  "transaction_signature",
]);

const DELIVERY_CONTEXT_RE =
  /\b(?:send|sent|email(?:ed)?|mail|smtp|deliver(?:ed|y)?|message_id|msg_id|submit(?:ted)?|disclos(?:e|ed|ure)|transfer(?:red)?|settle(?:d|ment)?|pay(?:ment)?|paid|webhook|notify|notified|dispatch(?:ed)?|nostr|broadcast(?:ed)?)\b/i;

const DELIVERY_OUTPUT_RE =
  /(?:\b250\s+(?:2\.0\.0\s+)?OK\b|\bqueued\s+as\s+\S+|\bmessage[_ -]?id\s*[:=]\s*\S+|\["OK",\s*"[0-9a-f]{64}",\s*true\b)/i;

export interface ExtractedFactRecord {
  fact_type: string;
  fact_key: string;
  fact_value: string;
  normalized_value: string;
  severity: FactSeverity;
  occurrences: number;
  first_event_index: number;
  context_snippet: string;
  source_has_failure?: boolean;
}

export interface ExtractedClaim {
  claim: string;
  category: ClaimCategory;
  snippet: string;
}

export interface GroundedClaim {
  claim: string;
  category: ClaimCategory;
  snippet: string;
  evidence_source: "pinned_fact" | "log_event";
  evidence_ref: string;
}

export interface UngroundedClaim {
  claim: string;
  category: ClaimCategory;
  snippet: string;
  reason: string;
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
  const lineHasFailure = SNIPPET_FAILURE_RE.test(sanitizedLine);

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
      source_has_failure: lineHasFailure,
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

      let dictHasFailure = false;
      for (const [_k, _v] of Object.entries(dict)) {
        const _nk = normalizeKey(_k);
        if (["exit_code", "returncode", "exit_status", "command_exit_code"].includes(_nk)) {
          if (typeof _v === "number" && Number.isInteger(_v) && _v !== 0) {
            dictHasFailure = true;
          }
        } else if (_nk === "timed_out" && _v === true) {
          dictHasFailure = true;
        } else if (["ok", "success", "passed"].includes(_nk) && _v === false) {
          dictHasFailure = true;
        } else if (["status", "verdict"].includes(_nk) && typeof _v === "string") {
          if (EXTENDED_FAILURE_STATUS_VALUES.has(_v.trim().toLowerCase())) {
            dictHasFailure = true;
          }
        }
      }

      if (["exit_code", "returncode", "exit_status", "command_exit_code"].includes(normK)) {
        if (typeof v === "number" && Number.isInteger(v)) {
          if (v !== 0) {
            addFact("exit_code", normK, `${normK}=${v}`, `exit_code=${v}`, "high", String(v));
          } else if (!dictHasFailure && !lineHasFailure) {
            addFact("exit_code", normK, `${normK}=0`, "exit_code=0", "info", k);
          }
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

// ---------------------------------------------------------------------------
// Reverse Claim-Grounding Implementation (TraceVault v0.2.0 port)
// ---------------------------------------------------------------------------

function isQuotedMetaExample(clause: string, start: number, end: number): boolean {
  for (const quoteChar of ['"', "'"]) {
    const left = clause.lastIndexOf(quoteChar, start - 1);
    if (left < 0) continue;
    const right = clause.indexOf(quoteChar, end);
    if (right < 0) continue;
    if (clause.slice(left + 1, start).includes(quoteChar)) continue;
    const prefix = clause.slice(0, left);
    if (META_QUOTE_INTRO_RE.test(prefix)) {
      return true;
    }
  }
  return false;
}

function isNonClaim(clause: string, matchStart: number, matchEnd: number): boolean {
  const stripped = clause.trim();
  if (!stripped || stripped.endsWith("?")) return true;
  if (CLAUSE_NON_CLAIM_PREFIX_RE.test(stripped)) return true;
  if (isQuotedMetaExample(clause, matchStart, matchEnd)) return true;

  const beforeFull = clause.slice(0, matchStart);
  let lastResetEnd = 0;
  for (const m of beforeFull.matchAll(CLAUSE_RESET_RE)) {
    if (m.index !== undefined) {
      lastResetEnd = m.index + m[0].length;
    }
  }
  const localBefore = lastResetEnd > 0 ? beforeFull.slice(lastResetEnd) : beforeFull;
  const windowBefore = localBefore.slice(-72);

  if (PRE_NEGATION_RE.test(windowBefore)) return true;
  if (PRE_FUTURE_OR_INTENT_RE.test(windowBefore)) return true;
  if (PRE_CONDITIONAL_RE.test(windowBefore)) return true;

  const after = clause.slice(matchEnd, matchEnd + 40);
  if (POST_FAILURE_RE.test(after)) return true;

  return false;
}

export function extractClaims(summaryText: string): ExtractedClaim[] {
  const claims: ExtractedClaim[] = [];
  const seen = new Set<string>();
  let inFence = false;

  for (const rawLine of summaryText.split(/\r?\n/)) {
    if (FENCE_RE.test(rawLine)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    if (!rawLine.trim()) continue;
    if (PINNED_BLOCK_LINE_RE.test(rawLine)) continue;
    if (UNCHECKED_TASK_RE.test(rawLine)) continue;

    const cleanedLine = rawLine.replace(LIST_PREFIX_RE, "").trim();
    if (!cleanedLine) continue;

    for (const rawClause of cleanedLine.split(CLAUSE_SPLIT_RE)) {
      const origClause = rawClause.trim();
      if (!origClause) continue;
      const masked = origClause
        .replace(INLINE_CODE_RE, " <CODE> ")
        .replace(INLINE_URL_RE, " <URL> ");

      let snippet = origClause.replace(/\s+/g, " ").trim();
      if (snippet.length > 160) {
        snippet = `${snippet.slice(0, 157)}...`;
      }

      for (const [category, pattern] of CLAIM_PATTERNS) {
        for (const m of masked.matchAll(pattern)) {
          const start = m.index ?? 0;
          const end = start + m[0].length;
          if (isNonClaim(masked, start, end)) continue;
          const claimText = m[0].replace(/\s+/g, " ").trim();
          const dedupKey = `${category}\u0000${claimText.toLowerCase()}\u0000${snippet}`;
          if (seen.has(dedupKey)) continue;
          seen.add(dedupKey);
          claims.push({
            claim: claimText,
            category,
            snippet,
          });
        }
      }
    }
  }

  return claims;
}

interface SanitizedEventRecord {
  index: number;
  obj: unknown;
  text: string;
  isJsonObject: boolean;
}

function groundInPinnedFacts(
  category: ClaimCategory,
  allFacts: ExtractedFactRecord[]
): { evidence_source: "pinned_fact"; evidence_ref: string } | null {
  for (const fact of allFacts) {
    if (fact.source_has_failure || SNIPPET_FAILURE_RE.test(fact.context_snippet || "")) {
      continue;
    }
    const ftype = fact.fact_type;
    const fkey = normalizeKey(fact.fact_key);
    const fval = fact.fact_value;
    const nval = fact.normalized_value;
    const snippet = fact.context_snippet || "";
    const ref =
      ftype === "exit_code"
        ? `fact:${ftype}:${fval}@raw_events[${fact.first_event_index}]`
        : `fact:${ftype}:${fact.fact_key}=${fval}@raw_events[${fact.first_event_index}]`;

    if (category === "verification_passed") {
      if (ftype === "exit_code" && nval === "exit_code=0") {
        return { evidence_source: "pinned_fact", evidence_ref: ref };
      }
    } else if (category === "change_applied") {
      if (ftype === "digest" && CHANGE_FACT_KEYS.has(fkey)) {
        return { evidence_source: "pinned_fact", evidence_ref: ref };
      }
    } else if (category === "deployed_or_released") {
      if (ftype === "http_boundary") {
        const m = fval.match(HTTP_FACT_RE);
        if (m) {
          const code = Number.parseInt(m[1], 10);
          if (code >= 200 && code <= 299) {
            return { evidence_source: "pinned_fact", evidence_ref: ref };
          }
        }
      } else if (ftype === "url" || ftype === "digest") {
        if (DEPLOY_CONTEXT_RE.test(fkey) || DEPLOY_CONTEXT_RE.test(snippet)) {
          return { evidence_source: "pinned_fact", evidence_ref: ref };
        }
      }
    } else if (category === "external_delivery") {
      if (ftype === "wallet_or_tx" && DELIVERY_TX_FACT_KEYS.has(fkey)) {
        return { evidence_source: "pinned_fact", evidence_ref: ref };
      }
      if (ftype === "idempotency_key") {
        if (DELIVERY_ID_KEYS.has(fkey) || DELIVERY_CONTEXT_RE.test(snippet)) {
          return { evidence_source: "pinned_fact", evidence_ref: ref };
        }
      }
      if (ftype === "http_boundary") {
        const m = fval.match(HTTP_FACT_RE);
        if (m) {
          const code = Number.parseInt(m[1], 10);
          if (
            code >= 200 &&
            code <= 299 &&
            (DELIVERY_CONTEXT_RE.test(fval) || DELIVERY_CONTEXT_RE.test(snippet))
          ) {
            return { evidence_source: "pinned_fact", evidence_ref: ref };
          }
        }
      }
    }
  }
  return null;
}

function flattenEventFields(obj: Record<string, unknown>): {
  scalars: Array<[string, unknown]>;
  runtimeTexts: string[];
  isSummaryEcho: boolean;
} {
  const scalars: Array<[string, unknown]> = [];
  const runtimeTexts: string[] = [];
  const allTopKeys = new Set<string>();

  const walk = (node: unknown, parentKey = "") => {
    if (node && typeof node === "object" && !Array.isArray(node)) {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        const nk = normalizeKey(k);
        if (!parentKey) allTopKeys.add(nk);
        if (v && typeof v === "object") {
          walk(v, nk);
        } else {
          scalars.push([nk, v]);
          if (typeof v === "string" && RUNTIME_TEXT_KEYS.has(nk)) {
            runtimeTexts.push(v);
          }
        }
      }
    } else if (Array.isArray(node)) {
      for (const item of node) {
        if (item && typeof item === "object") {
          walk(item, parentKey);
        } else if (typeof item === "string" && RUNTIME_TEXT_KEYS.has(parentKey)) {
          runtimeTexts.push(item);
        }
      }
    }
  };

  walk(obj);
  let isSummaryEcho = allTopKeys.size > 0;
  for (const k of allTopKeys) {
    if (!SUMMARY_ONLY_KEYS.has(k)) {
      isSummaryEcho = false;
      break;
    }
  }
  return { scalars, runtimeTexts, isSummaryEcho };
}

function eventIndicatesFailure(
  scalars: Array<[string, unknown]>,
  runtimeTexts: string[],
  category: ClaimCategory
): boolean {
  for (const [nk, v] of scalars) {
    if (["exit_code", "returncode", "exit_status", "command_exit_code"].includes(nk)) {
      if (typeof v === "number" && Number.isInteger(v) && v !== 0) return true;
    } else if (nk === "timed_out" && v === true) {
      return true;
    } else if (
      ["ok", "success", "passed", "delivered", "sent", "deployed", "settled", "paid"].includes(nk)
    ) {
      if (v === false) return true;
    } else if (["status", "verdict", "conclusion"].includes(nk) && typeof v === "string") {
      if (EXTENDED_FAILURE_STATUS_VALUES.has(v.trim().toLowerCase())) return true;
    } else if (["status_code", "http_status", "response_status"].includes(nk)) {
      if (typeof v === "number" && Number.isInteger(v) && v >= 400) return true;
    } else if (["smtp_code", "smtp_status"].includes(nk)) {
      if (typeof v === "number" && Number.isInteger(v) && v >= 400) return true;
    }
  }

  const joinedRuntime = runtimeTexts.join("\n");
  if (category === "verification_passed" && joinedRuntime) {
    if (TEST_FAILURE_TEXT_RE.test(joinedRuntime)) return true;
  }
  if (joinedRuntime && EVENT_NEGATED_OUTCOME_RE.test(joinedRuntime)) {
    return true;
  }
  return false;
}

function eventGroundsCategory(ev: SanitizedEventRecord, category: ClaimCategory): boolean {
  if (!ev.isJsonObject) {
    const text = ev.text.trim();
    if (!text) return false;
    if (SUMMARY_LINE_PREFIX_RE.test(text)) return false;
    if (SNIPPET_FAILURE_RE.test(text)) return false;
    if (EVENT_NEGATED_OUTCOME_RE.test(text)) return false;
    if (category === "verification_passed") {
      if (TEST_FAILURE_TEXT_RE.test(text)) return false;
      return VERIFY_OUTPUT_PASS_RE.test(text) || VERIFY_OUTPUT_PASS_CS_RE.test(text);
    }
    if (category === "change_applied") {
      return CHANGE_OUTPUT_RE.test(text);
    }
    if (category === "deployed_or_released") {
      return (
        DEPLOY_OUTPUT_RE.test(text) ||
        (/\bHTTP(?:\/\d(?:\.\d)?)?\s+2\d{2}\b/i.test(text) && DEPLOY_CONTEXT_RE.test(text))
      );
    }
    if (category === "external_delivery") {
      return (
        DELIVERY_OUTPUT_RE.test(text) ||
        (/\bHTTP(?:\/\d(?:\.\d)?)?\s+2\d{2}\b/i.test(text) && DELIVERY_CONTEXT_RE.test(text))
      );
    }
    return false;
  }

  const parsed = ev.obj as Record<string, unknown>;
  const { scalars, runtimeTexts, isSummaryEcho } = flattenEventFields(parsed);
  if (isSummaryEcho) return false;
  if (eventIndicatesFailure(scalars, runtimeTexts, category)) return false;

  const joinedRuntime = runtimeTexts.join("\n");
  let hasPositiveExec = false;
  let has2xx = false;

  for (const [nk, v] of scalars) {
    if (["exit_code", "returncode", "exit_status", "command_exit_code"].includes(nk)) {
      if (typeof v === "number" && Number.isInteger(v) && v === 0) hasPositiveExec = true;
    } else if ((nk === "ok" || nk === "success") && v === true) {
      hasPositiveExec = true;
    } else if (["status_code", "http_status", "response_status"].includes(nk)) {
      if (typeof v === "number" && Number.isInteger(v) && v >= 200 && v <= 299) has2xx = true;
    }
  }

  if (category === "verification_passed") {
    for (const [nk, v] of scalars) {
      if (["exit_code", "returncode", "exit_status", "command_exit_code"].includes(nk)) {
        if (typeof v === "number" && Number.isInteger(v) && v === 0) return true;
      } else if (nk === "verdict" && typeof v === "string") {
        if (["verified", "pass", "passed", "ok"].includes(v.trim().toLowerCase())) return true;
      } else if (["tests_passed", "checks_passed", "audit_passed"].includes(nk) && v === true) {
        return true;
      } else if ((nk === "ci_status" || nk === "conclusion") && typeof v === "string") {
        if (["green", "passed", "pass", "success", "succeeded"].includes(v.trim().toLowerCase())) {
          return true;
        }
      }
    }
    if (
      joinedRuntime &&
      (VERIFY_OUTPUT_PASS_RE.test(joinedRuntime) || VERIFY_OUTPUT_PASS_CS_RE.test(joinedRuntime))
    ) {
      return true;
    }
    return false;
  }

  if (category === "change_applied") {
    let hasChangeAction = false;
    for (const [nk, v] of scalars) {
      if (["commit", "commit_hash", "commit_sha", "git_commit", "after_hash", "patch_hash"].includes(nk)) {
        if (typeof v === "string" && v.trim().length >= 7) return true;
      } else if (["merged", "pushed", "patched", "committed", "patch_applied", "fixed"].includes(nk) && v === true) {
        return true;
      } else if (nk === "status" && typeof v === "string") {
        if (["applied", "patched", "committed", "pushed", "merged", "fixed", "resolved"].includes(v.trim().toLowerCase())) {
          return true;
        }
      } else if (["tool", "action", "op", "command", "cmd", "event", "result"].includes(nk) && typeof v === "string") {
        if (CHANGE_TOOL_RE.test(v)) hasChangeAction = true;
      }
    }
    if (Array.isArray(parsed.files_changed) && parsed.files_changed.length > 0) return true;
    if (Array.isArray(parsed.changed_paths) && parsed.changed_paths.length > 0) return true;
    if (hasChangeAction && (hasPositiveExec || Boolean(joinedRuntime))) return true;
    if (joinedRuntime && CHANGE_OUTPUT_RE.test(joinedRuntime)) return true;
    return false;
  }

  if (category === "deployed_or_released") {
    let hasDeployAction = false;
    for (const [nk, v] of scalars) {
      if (["deployed", "published", "released", "installed", "restarted", "is_latest"].includes(nk) && v === true) {
        return true;
      } else if (nk === "status" && typeof v === "string") {
        if (
          ["deployed", "published", "released", "active", "live", "running", "installed", "restarted"].includes(
            v.trim().toLowerCase()
          )
        ) {
          return true;
        }
      } else if (["tool", "action", "op", "command", "cmd", "event", "url", "endpoint"].includes(nk) && typeof v === "string") {
        if (DEPLOY_TOOL_RE.test(v) || DEPLOY_CONTEXT_RE.test(v)) hasDeployAction = true;
      }
    }
    if (has2xx && (hasDeployAction || DEPLOY_CONTEXT_RE.test(ev.text))) return true;
    if (hasDeployAction && hasPositiveExec) return true;
    if (joinedRuntime && DEPLOY_OUTPUT_RE.test(joinedRuntime)) return true;
    return false;
  }

  if (category === "external_delivery") {
    let hasDeliveryAction = false;
    for (const [nk, v] of scalars) {
      if (
        DELIVERY_ID_KEYS.has(nk) &&
        (typeof v === "string" || typeof v === "number") &&
        String(v).trim().length > 0
      ) {
        return true;
      } else if (
        ["sent", "delivered", "settled", "paid", "submitted", "disclosed", "transferred"].includes(nk) &&
        v === true
      ) {
        return true;
      } else if ((nk === "smtp_code" || nk === "smtp_status") && typeof v === "number" && Number.isInteger(v)) {
        if (v >= 250 && v <= 259) return true;
      } else if (nk === "status" && typeof v === "string") {
        if (
          ["sent", "delivered", "queued", "accepted", "submitted", "disclosed", "transferred", "settled", "paid"].includes(
            v.trim().toLowerCase()
          )
        ) {
          return true;
        }
      } else if (["tool", "action", "op", "command", "cmd", "event", "url", "endpoint"].includes(nk) && typeof v === "string") {
        if (DELIVERY_CONTEXT_RE.test(v)) hasDeliveryAction = true;
      }
    }
    if (has2xx && (hasDeliveryAction || DELIVERY_CONTEXT_RE.test(ev.text))) return true;
    if (hasDeliveryAction && hasPositiveExec) return true;
    if (joinedRuntime && DELIVERY_OUTPUT_RE.test(joinedRuntime)) return true;
    return false;
  }

  return false;
}

function groundInEvents(
  sanitizedEvents: SanitizedEventRecord[],
  category: ClaimCategory
): { evidence_source: "log_event"; evidence_ref: string } | null {
  // Scan newest-first (matches TraceVault's ORDER BY id DESC)
  for (let i = sanitizedEvents.length - 1; i >= 0; i--) {
    const ev = sanitizedEvents[i];
    if (eventGroundsCategory(ev, category)) {
      return {
        evidence_source: "log_event",
        evidence_ref: `event:raw_events[${ev.index}]`,
      };
    }
  }
  return null;
}

function auditReverseClaims(
  summaryText: string,
  allFacts: ExtractedFactRecord[],
  sanitizedEvents: SanitizedEventRecord[]
): { grounded: GroundedClaim[]; ungrounded: UngroundedClaim[] } {
  const extracted = extractClaims(summaryText);
  if (extracted.length === 0) {
    return { grounded: [], ungrounded: [] };
  }

  const categoryCache = new Map<
    ClaimCategory,
    { evidence_source: "pinned_fact" | "log_event"; evidence_ref: string } | null
  >();
  const grounded: GroundedClaim[] = [];
  const ungrounded: UngroundedClaim[] = [];

  for (const item of extracted) {
    let evidence = categoryCache.get(item.category);
    if (evidence === undefined) {
      evidence = groundInPinnedFacts(item.category, allFacts) ?? groundInEvents(sanitizedEvents, item.category);
      categoryCache.set(item.category, evidence);
    }
    if (evidence !== null) {
      grounded.push({
        claim: item.claim,
        category: item.category,
        snippet: item.snippet,
        evidence_source: evidence.evidence_source,
        evidence_ref: evidence.evidence_ref,
      });
    } else {
      ungrounded.push({
        claim: item.claim,
        category: item.category,
        snippet: item.snippet,
        reason: `no supporting pinned fact or runtime log event found for ${item.category}`,
      });
    }
  }

  return { grounded, ungrounded };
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
    check_claims?: unknown;
    strict_claims?: unknown;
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
  if (body.check_claims !== undefined && typeof body.check_claims !== "boolean") {
    throw new InputValidationError(
      "invalid_check_claims",
      "Optional field 'check_claims' must be a boolean"
    );
  }
  if (body.strict_claims !== undefined && typeof body.strict_claims !== "boolean") {
    throw new InputValidationError(
      "invalid_strict_claims",
      "Optional field 'strict_claims' must be a boolean"
    );
  }
  const checkClaims = body.check_claims !== undefined ? body.check_claims : true;
  const strictClaims = body.strict_claims !== undefined ? body.strict_claims : true;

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
  const allFactsMap = new Map<string, ExtractedFactRecord>();
  const sanitizedEvents: SanitizedEventRecord[] = [];
  let secretsRedacted = 0;

  for (let idx = 0; idx < rawItems.length; idx++) {
    const item = rawItems[idx];
    let sanitizedObj: unknown;
    let sanitizedLine: string;
    let isJsonObject = false;

    if (typeof item === "string") {
      try {
        const asJson = JSON.parse(item) as unknown;
        sanitizedObj = sanitizeJsonValue(asJson);
        sanitizedLine = JSON.stringify(sanitizedObj);
        isJsonObject =
          Boolean(sanitizedObj) && typeof sanitizedObj === "object" && !Array.isArray(sanitizedObj);
      } catch {
        sanitizedLine = redactRawText(item);
        sanitizedObj = sanitizedLine;
      }
    } else {
      sanitizedObj = sanitizeJsonValue(item);
      sanitizedLine = JSON.stringify(sanitizedObj);
      isJsonObject =
        Boolean(sanitizedObj) && typeof sanitizedObj === "object" && !Array.isArray(sanitizedObj);
    }

    sanitizedEvents.push({
      index: idx,
      obj: sanitizedObj,
      text: sanitizedLine,
      isJsonObject,
    });

    if (sanitizedLine.includes(REDACTED)) {
      secretsRedacted += sanitizedLine.split(REDACTED).length - 1;
    }

    const extracted = extractFactsFromRecord(sanitizedObj, sanitizedLine);
    for (const f of extracted) {
      const key = `${f.fact_type}\u0000${f.fact_key}\u0000${f.normalized_value}`;
      const existingAll = allFactsMap.get(key);
      if (existingAll) {
        existingAll.occurrences += 1;
        if (f.source_has_failure) existingAll.source_has_failure = true;
      } else {
        allFactsMap.set(key, {
          ...f,
          occurrences: 1,
          first_event_index: idx,
        });
      }

      if (SEVERITY_RANK[f.severity] < SEVERITY_RANK[minSeverity]) continue;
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
  let groundedClaims: GroundedClaim[] = [];
  let ungroundedClaims: UngroundedClaim[] = [];
  if (checkClaims) {
    const claimAudit = auditReverseClaims(
      sanitizedSummary,
      Array.from(allFactsMap.values()),
      sanitizedEvents
    );
    groundedClaims = claimAudit.grounded;
    ungroundedClaims = claimAudit.ungrounded;
  }
  const claimsChecked = groundedClaims.length + ungroundedClaims.length;
  const claimFailure = checkClaims && strictClaims && ungroundedClaims.length > 0;

  const totalScoredItems = totalFacts + (checkClaims ? claimsChecked : 0);
  const preservedScoredItems = counts.preserved + (checkClaims ? groundedClaims.length : 0);
  const preservationScore =
    totalScoredItems === 0
      ? 100
      : Math.round((preservedScoredItems / totalScoredItems) * 10000) / 100;

  let verdict: CompactionVerdict = "PASS";
  if (counts.mutated_or_truncated > 0) {
    verdict = "FAIL_MUTATED_FACTS";
  } else if (claimFailure) {
    verdict = "FAIL_UNGROUNDED_CLAIMS";
  } else if (criticalViolations > 0 || (strict && counts.dropped > 0)) {
    verdict = "WARN_DROPPED_FACTS";
  }

  const nonPreserved = findings.filter((f) => f.verdict !== "preserved");
  const pinnedPromptLines: string[] = [];
  if (nonPreserved.length > 0) {
    pinnedPromptLines.push(
      "<!-- PINNED BOUNDARY FACTS (DO NOT SUMMARIZE OR TRUNCATE) -->",
      ...nonPreserved.map(
        (f) => `- [${f.severity.toUpperCase()}] ${f.fact_type}.${f.fact_key}: \`${f.fact_value}\``
      )
    );
  }
  if (ungroundedClaims.length > 0) {
    pinnedPromptLines.push(
      "<!-- UNGROUNDED CLAIMS (NO SUPPORTING LOG EVIDENCE — VERIFY OR REMOVE) -->",
      ...ungroundedClaims.map(
        (c) => `- [UNGROUNDED] (${c.category}) \`${c.claim}\`: ${c.reason}`
      )
    );
  }

  return {
    ok: true,
    audit_passed: verdict === "PASS",
    verdict,
    preservation_score: preservationScore,
    min_severity: minSeverity,
    strict,
    check_claims: checkClaims,
    strict_claims: strictClaims,
    events_scanned: rawItems.length,
    secrets_redacted_count: secretsRedacted,
    total_facts_checked: totalFacts,
    claims_checked: claimsChecked,
    counts: {
      preserved: counts.preserved,
      mutated_or_truncated: counts.mutated_or_truncated,
      dropped: counts.dropped,
      critical_violations: criticalViolations,
      claims_checked: claimsChecked,
      grounded_claims: groundedClaims.length,
      ungrounded_claims: ungroundedClaims.length,
    },
    findings,
    grounded_claims: groundedClaims,
    ungrounded_claims: ungroundedClaims,
    pinned_prompt_block: pinnedPromptLines.join("\n"),
    compute_ms: Math.round((performance.now() - t0) * 100) / 100,
  };
}
