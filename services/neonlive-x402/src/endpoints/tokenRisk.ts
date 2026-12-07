import { BASE_RPC_URLS, sanitizeQueryScalar, SOLANA_RPC_URLS } from "../config.js";

export class InputValidationError extends Error {
  public readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "InputValidationError";
    this.code = code;
  }
}

export interface SourceAttribution {
  source: string;
  ok: boolean;
  latency_ms: number;
  note?: string;
}

export interface RiskFlag {
  code: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  detail: string;
  source: string;
}

export type TokenVerdict = "PASS" | "CAUTION" | "BLOCK";

const TOKEN_RISK_CACHE_TTL_MS = 60_000;
const TOKEN_RISK_CACHE_MAX = 256;
const tokenRiskCache = new Map<string, { expiresAt: number; value: unknown }>();

function readTokenRiskCache<T extends Record<string, unknown>>(key: string): T | null {
  const entry = tokenRiskCache.get(key);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    tokenRiskCache.delete(key);
    return null;
  }
  return { ...(entry.value as T), cached: true };
}

function writeTokenRiskCache(key: string, value: unknown): void {
  if (tokenRiskCache.size >= TOKEN_RISK_CACHE_MAX) {
    const firstKey = tokenRiskCache.keys().next().value;
    if (firstKey) tokenRiskCache.delete(firstKey);
  }
  tokenRiskCache.set(key, { expiresAt: Date.now() + TOKEN_RISK_CACHE_TTL_MS, value });
}

function computeTokenDecision(params: {
  chain: "base" | "solana";
  symbol: string | null;
  riskScore: number;
  flags: RiskFlag[];
  isValidToken: boolean;
  honeypotRisk: boolean | null;
  rugged: boolean | null;
  dex: DexPairSummary | null;
}): {
  verdict: TokenVerdict;
  can_trade: boolean;
  honeypot_risk: boolean | null;
  liquidity_flag: "adequate" | "low" | "none" | "unknown";
  summary: string;
} {
  const hasCritical = params.flags.some((f) => f.severity === "critical");
  const hasHigh = params.flags.some((f) => f.severity === "high");

  let liquidityFlag: "adequate" | "low" | "none" | "unknown" = "unknown";
  if (params.dex) {
    if (params.dex.pairs_found === 0) {
      liquidityFlag = "none";
    } else if (params.dex.liquidity_usd !== null && params.dex.liquidity_usd < 10_000) {
      liquidityFlag = "low";
    } else if (params.dex.liquidity_usd !== null) {
      liquidityFlag = "adequate";
    }
  }

  let verdict: TokenVerdict = "PASS";
  if (hasCritical || params.riskScore >= 60 || params.honeypotRisk === true || params.rugged === true) {
    verdict = "BLOCK";
  } else if (hasHigh || params.riskScore >= 20) {
    verdict = "CAUTION";
  }

  const canTrade =
    params.isValidToken &&
    verdict !== "BLOCK" &&
    params.honeypotRisk !== true &&
    params.rugged !== true &&
    liquidityFlag !== "none";

  const label = params.symbol ? `${params.symbol} (${params.chain})` : `${params.chain} token`;
  const topCodes = params.flags
    .filter((f) => f.severity === "critical" || f.severity === "high" || f.severity === "medium")
    .slice(0, 3)
    .map((f) => f.code);

  let summary: string;
  if (verdict === "BLOCK") {
    summary = `BLOCK: ${label} failed safety checks (risk_score=${params.riskScore}; flags=${topCodes.join(", ") || "critical_risk"}).`;
  } else if (verdict === "CAUTION") {
    summary = `CAUTION: ${label} has moderate/elevated risk signals (risk_score=${params.riskScore}; flags=${topCodes.join(", ") || "review_flags"}).`;
  } else {
    const liqText =
      params.dex?.liquidity_usd != null
        ? `~$${Math.round(params.dex.liquidity_usd).toLocaleString("en-US")} DEX liquidity`
        : "no severe risk flags";
    summary = `PASS: ${label} appears safe to trade (risk_score=${params.riskScore}, ${liqText}).`;
  }

  return {
    verdict,
    can_trade: canTrade,
    honeypot_risk: params.honeypotRisk,
    liquidity_flag: liquidityFlag,
    summary,
  };
}

const EIP1967_IMPL_SLOT =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_ADMIN_SLOT =
  "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const EIP1822_PROXIABLE_SLOT =
  "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";

function parseAddressSlot(hexWord: string | null | undefined): string | null {
  if (!hexWord || typeof hexWord !== "string" || !hexWord.startsWith("0x")) {
    return null;
  }
  const clean = hexWord.slice(2).padStart(64, "0");
  const addrHex = clean.slice(24).toLowerCase();
  if (/^0{40}$/.test(addrHex)) {
    return null;
  }
  return `0x${addrHex}`;
}

function decodeAbiString(hex: string | null | undefined): string | null {
  if (!hex || typeof hex !== "string" || !hex.startsWith("0x") || hex === "0x") {
    return null;
  }
  const data = hex.slice(2);
  try {
    // Dynamic ABI string: offset (32 bytes) + length (32 bytes) + utf8 bytes
    if (data.length >= 128) {
      const offsetBytes = Number.parseInt(data.slice(0, 64), 16);
      if (offsetBytes === 32) {
        const lenBytes = Number.parseInt(data.slice(64, 128), 16);
        if (lenBytes >= 0 && lenBytes <= 256 && 128 + lenBytes * 2 <= data.length) {
          const strHex = data.slice(128, 128 + lenBytes * 2);
          return Buffer.from(strHex, "hex").toString("utf8").replace(/\0+$/g, "").trim();
        }
      }
    }
    // Fallback bytes32 null-padded string (e.g. MKR)
    if (data.length === 64) {
      const str = Buffer.from(data, "hex").toString("utf8").replace(/\0+$/g, "").trim();
      if (/^[\x20-\x7E]+$/.test(str)) {
        return str;
      }
    }
  } catch {
    return null;
  }
  return null;
}

function decodeUint256(hex: string | null | undefined): bigint | null {
  if (!hex || typeof hex !== "string" || !hex.startsWith("0x") || hex === "0x") {
    return null;
  }
  try {
    return BigInt(hex);
  } catch {
    return null;
  }
}

function formatUnits(raw: bigint, decimals: number): string {
  if (decimals <= 0) return raw.toString();
  const base = 10n ** BigInt(decimals);
  const whole = raw / base;
  const frac = (raw % base).toString().padStart(decimals, "0").replace(/0+$/, "");
  return frac ? `${whole.toString()}.${frac.slice(0, 8)}` : whole.toString();
}

function detectEip1167MinimalProxy(bytecodeHex: string): string | null {
  const clean = bytecodeHex.replace(/^0x/i, "").toLowerCase();
  const match = clean.match(/^363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/);
  return match ? `0x${match[1]}` : null;
}

async function callBaseRpcBatch(
  calls: Array<{ id: number; method: string; params: unknown[] }>
): Promise<{ results: Map<number, unknown>; rpcUrl: string; latencyMs: number }> {
  let lastErr = "unknown_rpc_error";
  for (const rpcUrl of BASE_RPC_URLS) {
    const t0 = performance.now();
    try {
      const res = await fetch(rpcUrl, {
        method: "POST",
        signal: AbortSignal.timeout(4500),
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          calls.map((c) => ({ jsonrpc: "2.0", id: c.id, method: c.method, params: c.params }))
        ),
      });
      if (!res.ok) {
        lastErr = `HTTP ${res.status}`;
        continue;
      }
      const arr = (await res.json()) as Array<{ id: number; result?: unknown; error?: unknown }>;
      if (!Array.isArray(arr)) {
        lastErr = "non_array_batch_response";
        continue;
      }
      const map = new Map<number, unknown>();
      for (const item of arr) {
        if (item && typeof item.id === "number" && item.error === undefined) {
          map.set(item.id, item.result);
        }
      }
      return { results: map, rpcUrl, latencyMs: Math.round(performance.now() - t0) };
    } catch (err) {
      lastErr = err instanceof Error ? err.message : String(err);
    }
  }
  throw new Error(`All Base RPC endpoints failed (${lastErr})`);
}

async function callSolanaRpc<T>(
  method: string,
  params: unknown[]
): Promise<{ result: T; rpcUrl: string; latencyMs: number }> {
  let lastErr = "unknown_rpc_error";
  for (const rpcUrl of SOLANA_RPC_URLS) {
    const t0 = performance.now();
    try {
      const res = await fetch(rpcUrl, {
        method: "POST",
        signal: AbortSignal.timeout(4500),
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      if (!res.ok) {
        lastErr = `HTTP ${res.status}`;
        continue;
      }
      const data = (await res.json()) as { result?: T; error?: { message?: string } };
      if (data.error) {
        lastErr = data.error.message || "rpc_error";
        continue;
      }
      return {
        result: data.result as T,
        rpcUrl,
        latencyMs: Math.round(performance.now() - t0),
      };
    } catch (err) {
      lastErr = err instanceof Error ? err.message : String(err);
    }
  }
  throw new Error(`All Solana RPC endpoints failed (${lastErr})`);
}

interface DexPairSummary {
  pairs_found: number;
  top_pair_dex: string | null;
  top_pair_address: string | null;
  price_usd: number | null;
  liquidity_usd: number | null;
  volume_24h_usd: number | null;
  fdv_usd: number | null;
  pair_created_at: string | null;
}

async function fetchDexScreener(
  expectedChainId: "base" | "solana",
  address: string
): Promise<{ data: DexPairSummary | null; attribution: SourceAttribution }> {
  const t0 = performance.now();
  try {
    const res = await fetch(
      `https://api.dexscreener.com/latest/dex/tokens/${encodeURIComponent(address)}`,
      {
        signal: AbortSignal.timeout(3500),
        headers: { Accept: "application/json" },
      }
    );
    const latency = Math.round(performance.now() - t0);
    if (!res.ok) {
      return {
        data: null,
        attribution: { source: "dexscreener", ok: false, latency_ms: latency, note: `HTTP ${res.status}` },
      };
    }
    const json = (await res.json()) as {
      pairs?: Array<{
        chainId?: string;
        dexId?: string;
        pairAddress?: string;
        priceUsd?: string;
        liquidity?: { usd?: number };
        volume?: { h24?: number };
        fdv?: number;
        pairCreatedAt?: number;
      }> | null;
    };
    const chainPairs = (json.pairs || []).filter(
      (p) => p.chainId?.toLowerCase() === expectedChainId
    );
    chainPairs.sort((a, b) => (b.liquidity?.usd ?? 0) - (a.liquidity?.usd ?? 0));
    const top = chainPairs[0];
    return {
      data: {
        pairs_found: chainPairs.length,
        top_pair_dex: top?.dexId ?? null,
        top_pair_address: top?.pairAddress ?? null,
        price_usd: top?.priceUsd ? Number.parseFloat(top.priceUsd) : null,
        liquidity_usd: typeof top?.liquidity?.usd === "number" ? top.liquidity.usd : null,
        volume_24h_usd: typeof top?.volume?.h24 === "number" ? top.volume.h24 : null,
        fdv_usd: typeof top?.fdv === "number" ? top.fdv : null,
        pair_created_at:
          typeof top?.pairCreatedAt === "number"
            ? new Date(top.pairCreatedAt).toISOString()
            : null,
      },
      attribution: { source: "dexscreener", ok: true, latency_ms: latency },
    };
  } catch (err) {
    return {
      data: null,
      attribution: {
        source: "dexscreener",
        ok: false,
        latency_ms: Math.round(performance.now() - t0),
        note: err instanceof Error ? err.message : String(err),
      },
    };
  }
}

function scoreToLevel(score: number): "low" | "medium" | "high" | "critical" {
  if (score >= 75) return "critical";
  if (score >= 45) return "high";
  if (score >= 20) return "medium";
  return "low";
}

export async function analyzeTokenRisk(chainRaw?: string, addressRaw?: string) {
  const chain = sanitizeQueryScalar(chainRaw).toLowerCase();
  const address = sanitizeQueryScalar(addressRaw);

  if (chain !== "base" && chain !== "solana") {
    throw new InputValidationError(
      "invalid_chain",
      "Query parameter 'chain' must be either 'base' or 'solana'"
    );
  }
  if (!address) {
    throw new InputValidationError(
      "missing_address",
      "Query parameter 'address' is required"
    );
  }

  if (chain === "base") {
    if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
      throw new InputValidationError(
        "invalid_evm_address",
        "Base address must be a 40-hex-character 0x-prefixed EVM address"
      );
    }
    const cacheKey = `base:${address.toLowerCase()}`;
    const cached = readTokenRiskCache<Awaited<ReturnType<typeof analyzeBaseToken>>>(cacheKey);
    if (cached) return cached;
    const fresh = await analyzeBaseToken(address);
    writeTokenRiskCache(cacheKey, fresh);
    return fresh;
  }

  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(address)) {
    throw new InputValidationError(
      "invalid_solana_address",
      "Solana mint address must be a valid base58 public key (32-44 chars)"
    );
  }
  const cacheKey = `solana:${address}`;
  const cached = readTokenRiskCache<Awaited<ReturnType<typeof analyzeSolanaToken>>>(cacheKey);
  if (cached) return cached;
  const fresh = await analyzeSolanaToken(address);
  writeTokenRiskCache(cacheKey, fresh);
  return fresh;
}

async function analyzeBaseToken(address: string) {
  const lowerAddr = address.toLowerCase();
  const sources: SourceAttribution[] = [];
  const flags: RiskFlag[] = [];
  let riskScore = 0;

  const rpcPromise = callBaseRpcBatch([
    { id: 1, method: "eth_getCode", params: [address, "latest"] },
    { id: 2, method: "eth_getStorageAt", params: [address, EIP1967_IMPL_SLOT, "latest"] },
    { id: 3, method: "eth_getStorageAt", params: [address, EIP1967_ADMIN_SLOT, "latest"] },
    { id: 4, method: "eth_getStorageAt", params: [address, EIP1822_PROXIABLE_SLOT, "latest"] },
    { id: 5, method: "eth_call", params: [{ to: address, data: "0x06fdde03" }, "latest"] }, // name()
    { id: 6, method: "eth_call", params: [{ to: address, data: "0x95d89b41" }, "latest"] }, // symbol()
    { id: 7, method: "eth_call", params: [{ to: address, data: "0x313ce567" }, "latest"] }, // decimals()
    { id: 8, method: "eth_call", params: [{ to: address, data: "0x18160ddd" }, "latest"] }, // totalSupply()
    { id: 9, method: "eth_call", params: [{ to: address, data: "0x8da5cb5b" }, "latest"] }, // owner()
  ]);

  const sourcifyPromise = (async () => {
    const t0 = performance.now();
    try {
      const res = await fetch(`https://sourcify.dev/server/v2/contract/8453/${address}`, {
        signal: AbortSignal.timeout(3500),
        headers: { Accept: "application/json" },
      });
      const latency = Math.round(performance.now() - t0);
      if (res.status === 404) {
        return {
          data: { verified: false, match: null as string | null, verified_at: null as string | null },
          attribution: { source: "sourcify_v2", ok: true, latency_ms: latency },
        };
      }
      if (!res.ok) {
        return {
          data: null,
          attribution: { source: "sourcify_v2", ok: false, latency_ms: latency, note: `HTTP ${res.status}` },
        };
      }
      const json = (await res.json()) as { match?: string | null; verifiedAt?: string | null };
      return {
        data: {
          verified: Boolean(json.match),
          match: json.match ?? null,
          verified_at: json.verifiedAt ?? null,
        },
        attribution: { source: "sourcify_v2", ok: true, latency_ms: latency },
      };
    } catch (err) {
      return {
        data: null,
        attribution: {
          source: "sourcify_v2",
          ok: false,
          latency_ms: Math.round(performance.now() - t0),
          note: err instanceof Error ? err.message : String(err),
        },
      };
    }
  })();

  const goplusPromise = (async () => {
    const t0 = performance.now();
    try {
      const res = await fetch(
        `https://api.gopluslabs.io/api/v1/token_security/8453?contract_addresses=${lowerAddr}`,
        {
          signal: AbortSignal.timeout(4000),
          headers: { Accept: "application/json" },
        }
      );
      const latency = Math.round(performance.now() - t0);
      if (!res.ok) {
        return {
          data: null,
          attribution: { source: "goplus_security", ok: false, latency_ms: latency, note: `HTTP ${res.status}` },
        };
      }
      const json = (await res.json()) as {
        code?: number;
        result?: Record<string, Record<string, unknown>>;
      };
      const entry = json.result?.[lowerAddr] ?? null;
      return {
        data: entry,
        attribution: {
          source: "goplus_security",
          ok: json.code === 1,
          latency_ms: latency,
          ...(entry ? {} : { note: "unindexed_token" }),
        },
      };
    } catch (err) {
      return {
        data: null,
        attribution: {
          source: "goplus_security",
          ok: false,
          latency_ms: Math.round(performance.now() - t0),
          note: err instanceof Error ? err.message : String(err),
        },
      };
    }
  })();

  const dexPromise = fetchDexScreener("base", address);

  const [rpcOut, sourcifyOut, goplusOut, dexOut] = await Promise.all([
    rpcPromise,
    sourcifyPromise,
    goplusPromise,
    dexPromise,
  ]);

  sources.push({
    source: `base_rpc (${rpcOut.rpcUrl})`,
    ok: true,
    latency_ms: rpcOut.latencyMs,
  });
  sources.push(sourcifyOut.attribution, goplusOut.attribution, dexOut.attribution);

  const rawCode = String(rpcOut.results.get(1) ?? "0x");
  const bytecodeBytes = rawCode.startsWith("0x") ? Math.max(0, (rawCode.length - 2) / 2) : 0;
  const isContract = bytecodeBytes > 0;

  if (!isContract) {
    flags.push({
      code: "NO_CONTRACT_BYTECODE",
      severity: "critical",
      detail: "Address has 0 bytes of deployed runtime bytecode on Base Mainnet (EOA or undeployed)",
      source: "base_rpc",
    });
    riskScore += 90;
  }

  const impl1967 = parseAddressSlot(rpcOut.results.get(2) as string | undefined);
  const admin1967 = parseAddressSlot(rpcOut.results.get(3) as string | undefined);
  const impl1822 = parseAddressSlot(rpcOut.results.get(4) as string | undefined);
  const minimalProxyTarget = isContract ? detectEip1167MinimalProxy(rawCode) : null;
  const isUpgradeableProxy = Boolean(impl1967 || impl1822);

  if (isUpgradeableProxy) {
    flags.push({
      code: "UPGRADEABLE_PROXY",
      severity: "low",
      detail: `Contract uses upgradeable proxy storage (implementation: ${impl1967 || impl1822})`,
      source: "base_rpc",
    });
    riskScore += 10;
  }

  const name = decodeAbiString(rpcOut.results.get(5) as string | undefined);
  const symbol = decodeAbiString(rpcOut.results.get(6) as string | undefined);
  const decimalsBig = decodeUint256(rpcOut.results.get(7) as string | undefined);
  const decimals = decimalsBig !== null && decimalsBig <= 255n ? Number(decimalsBig) : null;
  const totalSupplyBig = decodeUint256(rpcOut.results.get(8) as string | undefined);
  const ownerAddr = parseAddressSlot(rpcOut.results.get(9) as string | undefined);

  const totalSupplyRaw = totalSupplyBig !== null ? totalSupplyBig.toString() : null;
  const totalSupplyFormatted =
    totalSupplyBig !== null && decimals !== null ? formatUnits(totalSupplyBig, decimals) : null;

  if (sourcifyOut.data && isContract && !sourcifyOut.data.verified && !minimalProxyTarget) {
    flags.push({
      code: "SOURCIFY_UNVERIFIED",
      severity: "low",
      detail: "Proxy/token contract is not verified on Sourcify v2 (may still be verified on Etherscan/Basescan)",
      source: "sourcify_v2",
    });
    riskScore += 5;
  }

  let goplusSummary: Record<string, unknown> | null = null;
  if (goplusOut.data) {
    const gp = goplusOut.data;
    const isHoneypot = gp.is_honeypot === "1";
    const cannotSellAll = gp.cannot_sell_all === "1";
    const isMintable = gp.is_mintable === "1";
    const hiddenOwner = gp.hidden_owner === "1";
    const canTakeBackOwnership = gp.can_take_back_ownership === "1";
    const selfDestruct = gp.selfdestruct === "1";
    const isOpenSource = gp.is_open_source === "1";
    const buyTax = typeof gp.buy_tax === "string" && gp.buy_tax !== "" ? Number.parseFloat(gp.buy_tax) : null;
    const sellTax = typeof gp.sell_tax === "string" && gp.sell_tax !== "" ? Number.parseFloat(gp.sell_tax) : null;

    goplusSummary = {
      is_open_source: gp.is_open_source !== undefined ? isOpenSource : null,
      is_honeypot: gp.is_honeypot !== undefined ? isHoneypot : null,
      is_mintable: gp.is_mintable !== undefined ? isMintable : null,
      is_proxy: gp.is_proxy !== undefined ? gp.is_proxy === "1" : null,
      hidden_owner: gp.hidden_owner !== undefined ? hiddenOwner : null,
      can_take_back_ownership: gp.can_take_back_ownership !== undefined ? canTakeBackOwnership : null,
      selfdestruct: gp.selfdestruct !== undefined ? selfDestruct : null,
      cannot_sell_all: gp.cannot_sell_all !== undefined ? cannotSellAll : null,
      buy_tax: buyTax,
      sell_tax: sellTax,
      holder_count: typeof gp.holder_count === "string" ? Number.parseInt(gp.holder_count, 10) : null,
    };

    if (isHoneypot) {
      flags.push({
        code: "HONEYPOT_DETECTED",
        severity: "critical",
        detail: "GoPlus flags token as a honeypot (sells blocked or trapped)",
        source: "goplus_security",
      });
      riskScore += 85;
    }
    if (gp.is_open_source === "0") {
      flags.push({
        code: "UNVERIFIED_SOURCE_CODE",
        severity: "high",
        detail: "Contract source code is reported closed-source / unverified",
        source: "goplus_security",
      });
      riskScore += 30;
    }
    if (selfDestruct) {
      flags.push({
        code: "SELFDESTRUCT_CAPABLE",
        severity: "critical",
        detail: "Contract contains SELFDESTRUCT capability",
        source: "goplus_security",
      });
      riskScore += 60;
    }
    if (hiddenOwner || canTakeBackOwnership) {
      flags.push({
        code: "PRIVILEGED_HIDDEN_OR_RECLAIMABLE_OWNER",
        severity: "high",
        detail: "Contract exhibits hidden owner or ownership-reclaim logic",
        source: "goplus_security",
      });
      riskScore += 35;
    }
    if (isMintable) {
      flags.push({
        code: "MINTABLE_SUPPLY",
        severity: "medium",
        detail: "Token contract exposes mint capability to privileged role/minter",
        source: "goplus_security",
      });
      riskScore += 10;
    }
    if ((buyTax !== null && buyTax > 0.05) || (sellTax !== null && sellTax > 0.05)) {
      flags.push({
        code: "HIGH_TRANSFER_TAX",
        severity: sellTax && sellTax > 0.2 ? "critical" : "high",
        detail: `Elevated transfer tax observed (buy_tax=${buyTax ?? 0}, sell_tax=${sellTax ?? 0})`,
        source: "goplus_security",
      });
      riskScore += sellTax && sellTax > 0.2 ? 50 : 25;
    }
  }

  if (dexOut.data && isContract) {
    if (dexOut.data.pairs_found === 0) {
      flags.push({
        code: "NO_DEX_PAIRS_INDEXED",
        severity: "medium",
        detail: "No active Base DEX liquidity pairs returned by DexScreener",
        source: "dexscreener",
      });
      riskScore += 15;
    } else if (dexOut.data.liquidity_usd !== null && dexOut.data.liquidity_usd < 10_000) {
      flags.push({
        code: "LOW_DEX_LIQUIDITY",
        severity: "high",
        detail: `Top Base DEX pool has low liquidity ($${dexOut.data.liquidity_usd.toFixed(2)} USD)`,
        source: "dexscreener",
      });
      riskScore += 25;
    }
  }

  const clampedScore = Math.min(100, riskScore);
  const honeypotRisk =
    goplusSummary && typeof goplusSummary.is_honeypot === "boolean"
      ? (goplusSummary.is_honeypot as boolean)
      : null;
  const decision = computeTokenDecision({
    chain: "base",
    symbol,
    riskScore: clampedScore,
    flags,
    isValidToken: isContract,
    honeypotRisk,
    rugged: null,
    dex: dexOut.data,
  });

  return {
    ok: true,
    chain: "base" as const,
    network: "eip155:8453",
    address,
    analyzed_at: new Date().toISOString(),
    verdict: decision.verdict,
    summary: decision.summary,
    can_trade: decision.can_trade,
    honeypot_risk: decision.honeypot_risk,
    liquidity_flag: decision.liquidity_flag,
    risk_score: clampedScore,
    risk_level: scoreToLevel(clampedScore),
    risk_flags: flags,
    onchain: {
      is_contract: isContract,
      bytecode_bytes: bytecodeBytes,
      token: {
        name,
        symbol,
        decimals,
        total_supply_raw: totalSupplyRaw,
        total_supply_ui: totalSupplyFormatted,
        owner: ownerAddr,
      },
      proxy: {
        is_eip1967_or_uups_proxy: isUpgradeableProxy,
        eip1967_implementation: impl1967,
        eip1967_admin: admin1967,
        eip1822_implementation: impl1822,
        eip1167_minimal_proxy_target: minimalProxyTarget,
      },
    },
    enrichment: {
      sourcify: sourcifyOut.data,
      goplus: goplusSummary,
      dexscreener: dexOut.data,
    },
    sources,
  };
}

async function analyzeSolanaToken(mintAddress: string) {
  const sources: SourceAttribution[] = [];
  const flags: RiskFlag[] = [];
  let riskScore = 0;

  const accountPromise = callSolanaRpc<{
    value: null | {
      owner?: string;
      lamports?: number;
      data?: {
        program?: string;
        parsed?: {
          type?: string;
          info?: {
            decimals?: number;
            freezeAuthority?: string | null;
            isInitialized?: boolean;
            mintAuthority?: string | null;
            supply?: string;
            extensions?: Array<{ extension?: string; state?: unknown }>;
          };
        };
      };
    };
  }>("getAccountInfo", [mintAddress, { encoding: "jsonParsed" }]);

  const largestPromise = callSolanaRpc<{
    value?: Array<{
      address: string;
      amount: string;
      decimals: number;
      uiAmountString?: string;
    }>;
  }>("getTokenLargestAccounts", [mintAddress]).catch((err) => ({
    error: err instanceof Error ? err.message : String(err),
  }));

  const rugcheckPromise = (async () => {
    const t0 = performance.now();
    try {
      const res = await fetch(
        `https://api.rugcheck.xyz/v1/tokens/${encodeURIComponent(mintAddress)}/report`,
        {
          signal: AbortSignal.timeout(4000),
          headers: { Accept: "application/json" },
        }
      );
      const latency = Math.round(performance.now() - t0);
      if (!res.ok) {
        return {
          data: null,
          attribution: { source: "rugcheck", ok: false, latency_ms: latency, note: `HTTP ${res.status}` },
        };
      }
      const json = (await res.json()) as {
        tokenProgram?: string;
        rugged?: boolean;
        totalHolders?: number;
        tokenMeta?: { name?: string; symbol?: string; mutable?: boolean };
        score?: number;
        score_normalised?: number;
        lpLockedPct?: number;
        risks?: Array<{ name?: string; level?: string; description?: string; score?: number }>;
        topHolders?: Array<{
          address?: string;
          owner?: string;
          uiAmountString?: string;
          pct?: number;
          insider?: boolean;
        }>;
      };
      return {
        data: {
          name: json.tokenMeta?.name ?? null,
          symbol: json.tokenMeta?.symbol ?? null,
          mutable_metadata: typeof json.tokenMeta?.mutable === "boolean" ? json.tokenMeta.mutable : null,
          rugged: typeof json.rugged === "boolean" ? json.rugged : null,
          total_holders: typeof json.totalHolders === "number" ? json.totalHolders : null,
          score: typeof json.score === "number" ? json.score : null,
          score_normalised: typeof json.score_normalised === "number" ? json.score_normalised : null,
          lp_locked_pct: typeof json.lpLockedPct === "number" ? json.lpLockedPct : null,
          risks: (json.risks || []).slice(0, 10),
          top_holders: (json.topHolders || []).slice(0, 10),
        },
        attribution: { source: "rugcheck", ok: true, latency_ms: latency },
      };
    } catch (err) {
      return {
        data: null,
        attribution: {
          source: "rugcheck",
          ok: false,
          latency_ms: Math.round(performance.now() - t0),
          note: err instanceof Error ? err.message : String(err),
        },
      };
    }
  })();

  const dexPromise = fetchDexScreener("solana", mintAddress);

  const [acctOut, largestOut, rugcheckOut, dexOut] = await Promise.all([
    accountPromise,
    largestPromise,
    rugcheckPromise,
    dexPromise,
  ]);

  sources.push({
    source: `solana_rpc:getAccountInfo (${acctOut.rpcUrl})`,
    ok: true,
    latency_ms: acctOut.latencyMs,
  });

  if ("error" in largestOut) {
    sources.push({
      source: "solana_rpc:getTokenLargestAccounts",
      ok: false,
      latency_ms: 0,
      note: largestOut.error,
    });
  } else {
    sources.push({
      source: `solana_rpc:getTokenLargestAccounts (${largestOut.rpcUrl})`,
      ok: true,
      latency_ms: largestOut.latencyMs,
    });
  }
  sources.push(rugcheckOut.attribution, dexOut.attribution);

  const acct = acctOut.result?.value;
  if (!acct) {
    flags.push({
      code: "MINT_ACCOUNT_NOT_FOUND",
      severity: "critical",
      detail: "Account does not exist on Solana Mainnet",
      source: "solana_rpc",
    });
    riskScore += 95;
  }

  const ownerProgram = acct?.owner ?? null;
  const parsedInfo = acct?.data?.parsed?.info;
  const isMintAccount =
    acct?.data?.parsed?.type === "mint" &&
    (ownerProgram === "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA" ||
      ownerProgram === "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");

  if (acct && !isMintAccount) {
    flags.push({
      code: "NOT_SPL_MINT",
      severity: "critical",
      detail: `Account owner is '${ownerProgram}', not an initialized SPL Token or Token-2022 mint`,
      source: "solana_rpc",
    });
    riskScore += 90;
  }

  const mintAuthority = parsedInfo?.mintAuthority ?? null;
  const freezeAuthority = parsedInfo?.freezeAuthority ?? null;
  const decimals = typeof parsedInfo?.decimals === "number" ? parsedInfo.decimals : null;
  const supplyRawStr = parsedInfo?.supply ?? null;
  const supplyBig = supplyRawStr ? BigInt(supplyRawStr) : null;
  const supplyUi =
    supplyBig !== null && decimals !== null ? formatUnits(supplyBig, decimals) : null;
  const token2022Extensions = (parsedInfo?.extensions || [])
    .map((e) => e.extension)
    .filter((x): x is string => typeof x === "string");

  if (mintAuthority) {
    flags.push({
      code: "MINT_AUTHORITY_ENABLED",
      severity: "medium",
      detail: `Mint authority is active (${mintAuthority}); issuer can mint additional supply`,
      source: "solana_rpc",
    });
    riskScore += 15;
  }
  if (freezeAuthority) {
    flags.push({
      code: "FREEZE_AUTHORITY_ENABLED",
      severity: "medium",
      detail: `Freeze authority is active (${freezeAuthority}); issuer can freeze holder token accounts`,
      source: "solana_rpc",
    });
    riskScore += 15;
  }
  if (token2022Extensions.includes("permanentDelegate")) {
    flags.push({
      code: "TOKEN_2022_PERMANENT_DELEGATE",
      severity: "critical",
      detail: "Token-2022 permanentDelegate extension allows unilateral token seizure/burning",
      source: "solana_rpc",
    });
    riskScore += 65;
  }
  if (token2022Extensions.includes("transferHook") || token2022Extensions.includes("transferFeeConfig")) {
    flags.push({
      code: "TOKEN_2022_TRANSFER_HOOK_OR_FEE",
      severity: "medium",
      detail: `Token-2022 custom transfer extensions active: ${token2022Extensions.join(", ")}`,
      source: "solana_rpc",
    });
    riskScore += 20;
  }

  let topHoldersSummary: {
    source_used: "solana_rpc" | "rugcheck";
    top1_pct: number | null;
    top5_pct: number | null;
    top10_pct: number | null;
    accounts: Array<{
      token_account: string;
      owner?: string | null;
      ui_amount: string | null;
      pct_of_supply: number | null;
      insider?: boolean | null;
    }>;
  } | null = null;

  if (!("error" in largestOut) && Array.isArray(largestOut.result?.value) && supplyBig && supplyBig > 0n) {
    const accounts = largestOut.result.value.slice(0, 10).map((item) => {
      const amt = BigInt(item.amount || "0");
      const pct = Number((amt * 10000n) / supplyBig) / 100;
      return {
        token_account: item.address,
        ui_amount: item.uiAmountString ?? null,
        pct_of_supply: pct,
      };
    });
    const sumPct = (n: number) =>
      Math.round(
        accounts.slice(0, n).reduce((acc, cur) => acc + (cur.pct_of_supply ?? 0), 0) * 100
      ) / 100;
    const top1Pct = accounts.length > 0 ? sumPct(1) : null;
    const top5Pct = accounts.length > 0 ? sumPct(5) : null;
    const top10Pct = accounts.length > 0 ? sumPct(10) : null;

    topHoldersSummary = {
      source_used: "solana_rpc",
      top1_pct: top1Pct,
      top5_pct: top5Pct,
      top10_pct: top10Pct,
      accounts,
    };
  } else if (rugcheckOut.data?.top_holders && rugcheckOut.data.top_holders.length > 0) {
    const accounts = rugcheckOut.data.top_holders.slice(0, 10).map((h) => ({
      token_account: h.address ?? "",
      owner: h.owner ?? null,
      ui_amount: h.uiAmountString ?? null,
      pct_of_supply: typeof h.pct === "number" ? Math.round(h.pct * 100) / 100 : null,
      insider: typeof h.insider === "boolean" ? h.insider : null,
    }));
    const sumPct = (n: number) =>
      Math.round(
        accounts.slice(0, n).reduce((acc, cur) => acc + (cur.pct_of_supply ?? 0), 0) * 100
      ) / 100;
    topHoldersSummary = {
      source_used: "rugcheck",
      top1_pct: accounts.length > 0 ? sumPct(1) : null,
      top5_pct: accounts.length > 0 ? sumPct(5) : null,
      top10_pct: accounts.length > 0 ? sumPct(10) : null,
      accounts,
    };
  }

  if (topHoldersSummary) {
    const top10Pct = topHoldersSummary.top10_pct;
    if (top10Pct !== null && top10Pct > 70) {
      flags.push({
        code: "HIGH_TOP10_CONCENTRATION",
        severity: top10Pct > 90 ? "high" : "medium",
        detail: `Top 10 token accounts hold ${top10Pct}% of total supply (may include protocol vaults/DEX pools)`,
        source: topHoldersSummary.source_used,
      });
      riskScore += top10Pct > 90 ? 25 : 12;
    }
  }

  if (rugcheckOut.data?.rugged) {
    flags.push({
      code: "RUGCHECK_MARKED_RUGGED",
      severity: "critical",
      detail: "Token is explicitly marked as rugged by RugCheck",
      source: "rugcheck",
    });
    riskScore += 90;
  }

  if (rugcheckOut.data?.risks) {
    for (const r of rugcheckOut.data.risks) {
      if (r.level === "danger") {
        flags.push({
          code: `RUGCHECK_${(r.name || "DANGER").toUpperCase().replace(/[^A-Z0-9]+/g, "_")}`,
          severity: "high",
          detail: r.description || r.name || "RugCheck danger flag",
          source: "rugcheck",
        });
        riskScore += 25;
      }
    }
  }

  if (dexOut.data && isMintAccount) {
    if (dexOut.data.pairs_found === 0) {
      flags.push({
        code: "NO_DEX_PAIRS_INDEXED",
        severity: "medium",
        detail: "No active Solana DEX liquidity pairs returned by DexScreener",
        source: "dexscreener",
      });
      riskScore += 15;
    } else if (dexOut.data.liquidity_usd !== null && dexOut.data.liquidity_usd < 10_000) {
      flags.push({
        code: "LOW_DEX_LIQUIDITY",
        severity: "high",
        detail: `Top Solana DEX pool has low liquidity ($${dexOut.data.liquidity_usd.toFixed(2)} USD)`,
        source: "dexscreener",
      });
      riskScore += 25;
    }
  }

  const clampedScore = Math.min(100, riskScore);
  const decision = computeTokenDecision({
    chain: "solana",
    symbol: rugcheckOut.data?.symbol ?? null,
    riskScore: clampedScore,
    flags,
    isValidToken: isMintAccount,
    honeypotRisk: rugcheckOut.data?.rugged ?? null,
    rugged: rugcheckOut.data?.rugged ?? null,
    dex: dexOut.data,
  });

  return {
    ok: true,
    chain: "solana" as const,
    network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    address: mintAddress,
    analyzed_at: new Date().toISOString(),
    verdict: decision.verdict,
    summary: decision.summary,
    can_trade: decision.can_trade,
    honeypot_risk: decision.honeypot_risk,
    liquidity_flag: decision.liquidity_flag,
    risk_score: clampedScore,
    risk_level: scoreToLevel(clampedScore),
    risk_flags: flags,
    onchain: {
      exists: Boolean(acct),
      is_spl_mint: isMintAccount,
      owner_program: ownerProgram,
      token_standard:
        ownerProgram === "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
          ? "token-2022"
          : ownerProgram === "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
          ? "spl-token"
          : null,
      decimals,
      supply_raw: supplyRawStr,
      supply_ui: supplyUi,
      mint_authority: mintAuthority,
      freeze_authority: freezeAuthority,
      token_2022_extensions: token2022Extensions,
      top_holders: topHoldersSummary,
    },
    enrichment: {
      rugcheck: rugcheckOut.data,
      dexscreener: dexOut.data,
    },
    sources,
  };
}
