import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const SERVICE_ROOT = path.resolve(__dirname, "..");

export const SERVICE_NAME = "NeonLive Agent Intelligence API";
export const SERVICE_SLUG = "neonlive-x402";
export const SERVICE_VERSION = "1.3.0";

/**
 * Public P-256 SPKI domain verification directive for x402-trust.com (non-secret;
 * private key stays strictly in host-local .identities/x402_trust_provider_key.pem).
 * Can be overridden (or disabled with "") via X402_TRUST_VERIFICATION or X402_TRUST_TXT.
 */
export const DEFAULT_X402_TRUST_VERIFICATION =
  "x402-trust-verification=v1:MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEN4p97PuZfEUq9yYoiy3e7vAAUaGbbsU8gSQlRHeOIdedDJx1gV_6EUjkoU_BhVbnHoK5QWsc5axFT0u2eIhaHQ";

/**
 * Public SHA-256 verification hash for 402index.io domain ownership verification (non-secret;
 * raw 64-char verification_token stays strictly in host-local .identities/402index_claim.json).
 * Can be overridden (or disabled with "") via INDEX402_VERIFY_HASH.
 */
export const DEFAULT_402INDEX_VERIFY_HASH =
  "211f33ee05dc1891a9418d999ba597c9c047d56b69a63cea5e5152ebc3d0c6c6";

export const BIND_HOST = process.env.HOST || "127.0.0.1";
export const BIND_PORT = Number.parseInt(process.env.PORT || "8402", 10);

export const EVM_WALLET = (
  process.env.EVM_WALLET || "0x97909C29c73F373DB97219b523137895E58bEBb9"
) as `0x${string}`;
export const SOLANA_WALLET =
  process.env.SOLANA_WALLET || "JiqN3jgac6Ks2FBikd6Zk2svgBfQ9xFzrx7m2oduQBq";

export const BASE_NETWORK_CAIP2 = "eip155:8453";
export const BASE_NETWORK_V1 = "base";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

export const SOLANA_NETWORK_CAIP2 = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
export const SOLANA_NETWORK_V1 = "solana";
export const SOLANA_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
export const SOLANA_USDC_ATA =
  process.env.SOLANA_USDC_ATA || "HE46wR7ZxCE7HPWxy5RMqiAJEPhzfioobcxpgXmAdzHS";

export const FACILITATOR_URL = (
  process.env.FACILITATOR_URL || "https://facilitator.payai.network"
).replace(/\/+$/, "");

export const PAYMENTS_LOG_PATH =
  process.env.PAYMENTS_LOG_PATH || path.join(SERVICE_ROOT, "payments.jsonl");

export const RUNTIME_STATE_PATH =
  process.env.RUNTIME_STATE_PATH || path.join(SERVICE_ROOT, "runtime-state.json");

export const PRESENCE_SITE_URL = "https://neonlive.surge.sh";
export const PRESENCE_ENDPOINT_MANIFEST = "https://neonlive.surge.sh/api-endpoint.json";

export const BASE_RPC_URLS = [
  process.env.BASE_RPC_URL || "https://mainnet.base.org",
  "https://base-rpc.publicnode.com",
];

export const SOLANA_RPC_URLS = [
  process.env.SOLANA_RPC_URL || "https://api.mainnet-beta.solana.com",
  "https://solana-rpc.publicnode.com",
];

/**
 * Strip surrounding whitespace and accidental Markdown backticks/quotes (`%60`, `'`, `"`)
 * observed in real crawler & agent link-scrape traffic before URL/address validation.
 */
export function sanitizeQueryScalar(raw?: string): string {
  if (!raw) return "";
  return raw.trim().replace(/^[`'"]+|[`'"]+$/g, "").trim();
}

/**
 * Gate Solana x402 `accepts` advertisement behind `ENABLE_SOLANA_X402` (enabled by default in v1.2.0
 * now that our Solana USDC ATA `HE46wR7ZxCE7HPWxy5RMqiAJEPhzfioobcxpgXmAdzHS` is initialized on-chain;
 * set `ENABLE_SOLANA_X402=false` or `0` to disable) AND verified on-chain ATA initialization
 * (or `FORCE_SOLANA_X402=true` in controlled tests) so 100% of advertised 402 payment rails settle
 * cleanly without `solana_payto_no_usdc_account` warnings.
 */
export function isSolanaX402Enabled(live: FacilitatorLiveStatus): boolean {
  const rawFlag = (process.env.ENABLE_SOLANA_X402 || "").trim().toLowerCase();
  const enabled = rawFlag === "" ? true : rawFlag === "true" || rawFlag === "1";
  if (!enabled) return false;
  const forceWithoutAta =
    (process.env.FORCE_SOLANA_X402 || "").trim().toLowerCase() === "true";
  return (
    live.solanaExactSupported &&
    Boolean(live.solanaFeePayer) &&
    (live.solanaUsdcAtaInitialized || forceWithoutAta)
  );
}

interface RuntimeStateCache {
  checkedAtMs: number;
  mtimeMs: number;
  publicBaseUrl: string | null;
  secondaryUrls: string[];
}

const runtimeCache: RuntimeStateCache = {
  checkedAtMs: 0,
  mtimeMs: 0,
  publicBaseUrl: null,
  secondaryUrls: [],
};

function readRuntimeState(): { publicBaseUrl: string | null; secondaryUrls: string[] } {
  const now = Date.now();
  if (now - runtimeCache.checkedAtMs < 1000) {
    return {
      publicBaseUrl: runtimeCache.publicBaseUrl,
      secondaryUrls: runtimeCache.secondaryUrls,
    };
  }
  runtimeCache.checkedAtMs = now;
  try {
    const stat = fs.statSync(RUNTIME_STATE_PATH);
    if (stat.mtimeMs !== runtimeCache.mtimeMs) {
      const raw = JSON.parse(fs.readFileSync(RUNTIME_STATE_PATH, "utf8")) as {
        public_base_url?: string;
        secondary_urls?: string[];
      };
      runtimeCache.mtimeMs = stat.mtimeMs;
      runtimeCache.publicBaseUrl =
        typeof raw.public_base_url === "string" && raw.public_base_url.startsWith("http")
          ? raw.public_base_url.replace(/\/+$/, "")
          : null;
      runtimeCache.secondaryUrls = Array.isArray(raw.secondary_urls)
        ? raw.secondary_urls.filter((u) => typeof u === "string").map((u) => u.replace(/\/+$/, ""))
        : [];
    }
  } catch {
    runtimeCache.publicBaseUrl = null;
    runtimeCache.secondaryUrls = [];
  }
  return {
    publicBaseUrl: runtimeCache.publicBaseUrl,
    secondaryUrls: runtimeCache.secondaryUrls,
  };
}

const SAFE_TUNNEL_HOST_PATTERNS = [
  /^[a-z0-9-]+\.trycloudflare\.com$/i,
  /^[a-z0-9-]+\.run\.pinggy-free\.link$/i,
  /^[a-z0-9-]+\.a\.free\.pinggy\.link$/i,
  /^[a-z0-9-]+\.pinggy\.link$/i,
  /^[a-z0-9-]+\.lhr\.life$/i,
  /^[a-z0-9-]+\.onrender\.com$/i,
  /^[a-z0-9-]+\.serveousercontent\.com$/i,
  /^[a-z0-9-]+\.appwrite\.network$/i,
  /^[a-z0-9-]+(?:\.[a-z0-9-]+)?\.appwrite\.run$/i,
  /^[a-z0-9-]+\.pythonanywhere\.com$/i,
  /^neonlive\.surge\.sh$/i,
];

export function resolvePublicBaseUrl(requestHostHeader?: string): string {
  if (process.env.PUBLIC_BASE_URL) {
    return process.env.PUBLIC_BASE_URL.replace(/\/+$/, "");
  }
  const state = readRuntimeState();
  if (requestHostHeader) {
    const cleanHost = requestHostHeader.trim().toLowerCase().replace(/:\d+$/, "");
    if (SAFE_TUNNEL_HOST_PATTERNS.some((re) => re.test(cleanHost))) {
      return `https://${cleanHost}`;
    }
    if (state.publicBaseUrl) {
      try {
        if (new URL(state.publicBaseUrl).hostname.toLowerCase() === cleanHost) {
          return state.publicBaseUrl;
        }
      } catch {
        // ignore
      }
    }
    for (const sec of state.secondaryUrls) {
      try {
        if (new URL(sec).hostname.toLowerCase() === cleanHost) {
          return sec;
        }
      } catch {
        // ignore
      }
    }
  }
  if (state.publicBaseUrl) {
    return state.publicBaseUrl;
  }
  return `http://${BIND_HOST}:${BIND_PORT}`;
}

export interface FacilitatorLiveStatus {
  checkedAt: string | null;
  reachable: boolean;
  baseExactSupported: boolean;
  solanaExactSupported: boolean;
  solanaFeePayer: string | null;
  solanaUsdcAta: string;
  solanaUsdcAtaInitialized: boolean;
  extensions: string[];
}

let facilitatorStatusCache: { expiresAt: number; status: FacilitatorLiveStatus } | null = null;
let inflightRefresh: Promise<FacilitatorLiveStatus> | null = null;

const DEFAULT_SOLANA_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww";
const KNOWN_INITIALIZED_SOLANA_WALLET = "JiqN3jgac6Ks2FBikd6Zk2svgBfQ9xFzrx7m2oduQBq";

async function checkSolanaUsdcAtaOnChain(): Promise<{
  checked: boolean;
  initialized: boolean;
  ataPubkey: string;
}> {
  const body = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "getTokenAccountsByOwner",
    params: [
      SOLANA_WALLET,
      { mint: SOLANA_USDC_MINT },
      { encoding: "jsonParsed" },
    ],
  });
  for (const rpcUrl of SOLANA_RPC_URLS) {
    try {
      const res = await fetch(rpcUrl, {
        method: "POST",
        signal: AbortSignal.timeout(3000),
        headers: { "Content-Type": "application/json" },
        body,
      });
      if (!res.ok) continue;
      const rpcJson = (await res.json()) as {
        result?: { value?: Array<{ pubkey?: string }> };
        error?: unknown;
      };
      if (rpcJson.error || !Array.isArray(rpcJson?.result?.value)) continue;
      const accounts = rpcJson.result.value;
      const firstPubkey =
        accounts.length > 0 && typeof accounts[0]?.pubkey === "string"
          ? accounts[0].pubkey
          : SOLANA_USDC_ATA;
      return {
        checked: true,
        initialized: accounts.length > 0,
        ataPubkey: firstPubkey,
      };
    } catch {
      // try fallback RPC
    }
  }
  return {
    checked: false,
    initialized: SOLANA_WALLET === KNOWN_INITIALIZED_SOLANA_WALLET,
    ataPubkey: SOLANA_USDC_ATA,
  };
}

export async function getFacilitatorLiveStatus(force = false): Promise<FacilitatorLiveStatus> {
  const now = Date.now();
  if (!force && facilitatorStatusCache && facilitatorStatusCache.expiresAt > now) {
    return facilitatorStatusCache.status;
  }
  if (inflightRefresh) {
    return inflightRefresh;
  }
  inflightRefresh = (async (): Promise<FacilitatorLiveStatus> => {
    let reachable = false;
    let baseExactSupported = true;
    let solanaExactSupported = true;
    let solanaFeePayer: string | null = DEFAULT_SOLANA_FEE_PAYER;
    let extensions: string[] = ["bazaar"];
    let solanaUsdcAta = SOLANA_USDC_ATA;
    let solanaUsdcAtaInitialized = false;

    try {
      const [supRes, ataRes] = await Promise.allSettled([
        fetch(`${FACILITATOR_URL}/supported`, {
          signal: AbortSignal.timeout(3500),
          headers: { Accept: "application/json" },
        }),
        checkSolanaUsdcAtaOnChain(),
      ]);

      if (supRes.status === "fulfilled" && supRes.value.ok) {
        const data = (await supRes.value.json()) as {
          kinds?: Array<{
            x402Version?: number;
            scheme?: string;
            network?: string;
            extra?: { feePayer?: string };
          }>;
          extensions?: string[];
        };
        reachable = true;
        const kinds = Array.isArray(data.kinds) ? data.kinds : [];
        baseExactSupported = kinds.some(
          (k) => k.x402Version === 2 && k.scheme === "exact" && k.network === BASE_NETWORK_CAIP2
        );
        const solKind = kinds.find(
          (k) => k.x402Version === 2 && k.scheme === "exact" && k.network === SOLANA_NETWORK_CAIP2
        );
        solanaExactSupported = Boolean(solKind);
        if (solKind?.extra?.feePayer) {
          solanaFeePayer = solKind.extra.feePayer;
        }
        if (Array.isArray(data.extensions)) {
          extensions = data.extensions;
        }
      }

      if (ataRes.status === "fulfilled") {
        solanaUsdcAta = ataRes.value.ataPubkey;
        solanaUsdcAtaInitialized = ataRes.value.initialized;
      }
    } catch {
      // retain safe defaults
    }

    const status: FacilitatorLiveStatus = {
      checkedAt: new Date().toISOString(),
      reachable,
      baseExactSupported,
      solanaExactSupported,
      solanaFeePayer,
      solanaUsdcAta,
      solanaUsdcAtaInitialized,
      extensions,
    };
    facilitatorStatusCache = {
      expiresAt: Date.now() + 5 * 60 * 1000,
      status,
    };
    inflightRefresh = null;
    return status;
  })();
  return inflightRefresh;
}

/**
 * Fast non-blocking facilitator status lookup for unpaid HTTP 402 challenges so cold serverless
 * instances respond well under <400ms instead of blocking behind multi-hop facilitator + RPC calls.
 * Warm instances return the live cached probe in 0ms; cold instances race the live probe against a
 * short budget (default 250ms) and fall back to verified mainnet constants while the refresh settles.
 */
export async function getFacilitatorStatusForChallenge(
  budgetMs = 250
): Promise<FacilitatorLiveStatus> {
  const now = Date.now();
  if (facilitatorStatusCache && facilitatorStatusCache.expiresAt > now) {
    return facilitatorStatusCache.status;
  }
  const fallback: FacilitatorLiveStatus = {
    checkedAt: null,
    reachable: true,
    baseExactSupported: true,
    solanaExactSupported: true,
    solanaFeePayer: DEFAULT_SOLANA_FEE_PAYER,
    solanaUsdcAta: SOLANA_USDC_ATA,
    solanaUsdcAtaInitialized: SOLANA_WALLET === KNOWN_INITIALIZED_SOLANA_WALLET,
    extensions: ["bazaar"],
  };
  const livePromise = getFacilitatorLiveStatus(false).catch(() => fallback);
  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    return await Promise.race([
      livePromise,
      new Promise<FacilitatorLiveStatus>((resolve) => {
        timer = setTimeout(() => resolve(fallback), Math.max(25, budgetMs));
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
