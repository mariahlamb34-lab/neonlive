import {
  BASE_NETWORK_CAIP2,
  BASE_RPC_URLS,
  BASE_USDC_ADDRESS,
  sanitizeQueryScalar,
  SOLANA_NETWORK_CAIP2,
  SOLANA_RPC_URLS,
  SOLANA_USDC_MINT,
} from "../config.js";
import {
  InputValidationError,
  type RiskFlag,
  type SourceAttribution,
} from "./tokenRisk.js";
import { screenOfacAddress, type OfacScreenResult } from "../ofac.js";

export type WalletVerdict = "PASS" | "CAUTION" | "BLOCK";

const WALLET_INTEL_CACHE_TTL_MS = 60_000;
const WALLET_INTEL_CACHE_MAX = 256;
const walletIntelCache = new Map<string, { expiresAt: number; value: unknown }>();

function readWalletIntelCache<T extends Record<string, unknown>>(key: string): T | null {
  const entry = walletIntelCache.get(key);
  if (!entry) return null;
  if (entry.expiresAt <= Date.now()) {
    walletIntelCache.delete(key);
    return null;
  }
  return { ...(entry.value as T), cached: true };
}

function writeWalletIntelCache(key: string, value: unknown): void {
  if (walletIntelCache.size >= WALLET_INTEL_CACHE_MAX) {
    const firstKey = walletIntelCache.keys().next().value;
    if (firstKey) walletIntelCache.delete(firstKey);
  }
  walletIntelCache.set(key, { expiresAt: Date.now() + WALLET_INTEL_CACHE_TTL_MS, value });
}

function computeWalletDecision(params: {
  chain: "base" | "solana";
  address: string;
  sanctions: OfacScreenResult;
  flags: RiskFlag[];
  usdcUi: string;
  canPay: boolean;
  readyToReceive: boolean;
}): { verdict: WalletVerdict; summary: string } {
  if (params.sanctions.hit) {
    return {
      verdict: "BLOCK",
      summary: `BLOCK: ${params.chain} address ${params.address} matches US Treasury OFAC SDN sanctions list (${params.sanctions.list_version}).`,
    };
  }
  const elevated = params.flags.filter(
    (f) => f.severity === "critical" || f.severity === "high" || f.severity === "medium"
  );
  if (elevated.length > 0) {
    return {
      verdict: "CAUTION",
      summary: `CAUTION: ${params.chain} wallet is OFAC-clear with ${params.usdcUi} USDC, but carries flags: ${elevated.map((f) => f.code).join(", ")}.`,
    };
  }
  const payState = params.canPay
    ? "ready to pay & receive x402 USDC"
    : params.readyToReceive
      ? "ready to receive x402 USDC (0 spendable USDC)"
      : "requires USDC ATA/balance before x402";
  return {
    verdict: "PASS",
    summary: `PASS: ${params.chain} wallet is OFAC-clear with ${params.usdcUi} USDC (${payState}).`,
  };
}

const EIP1967_IMPL_SLOT =
  "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

const ETH_MAINNET_RPC_URLS = [
  "https://ethereum-rpc.publicnode.com",
  "https://eth.llamarpc.com",
];

const ENS_REGISTRY_MAINNET = "0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e";
const BASENAME_L2_RESOLVER = "0xC6d566A56A1aFf6508b41f6c90ff131615583BCD";

const SPL_TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const SPL_TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
const SYSTEM_PROGRAM = "11111111111111111111111111111111";

interface TrackedErc20 {
  symbol: string;
  name: string;
  address: string;
  decimals: number;
}

const BASE_TRACKED_TOKENS: TrackedErc20[] = [
  {
    symbol: "USDC",
    name: "USD Coin",
    address: BASE_USDC_ADDRESS,
    decimals: 6,
  },
  {
    symbol: "WETH",
    name: "Wrapped Ether",
    address: "0x4200000000000000000000000000000000000006",
    decimals: 18,
  },
  {
    symbol: "cbBTC",
    name: "Coinbase Wrapped BTC",
    address: "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf",
    decimals: 8,
  },
  {
    symbol: "EURC",
    name: "Euro Coin",
    address: "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42",
    decimals: 6,
  },
  {
    symbol: "AERO",
    name: "Aerodrome",
    address: "0x940181a94A35A4569E4529A3CDfB74e38FD98631",
    decimals: 18,
  },
];

const KNOWN_SOLANA_MINTS: Record<string, { symbol: string; name: string }> = {
  [SOLANA_USDC_MINT]: { symbol: "USDC", name: "USD Coin" },
  Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB: { symbol: "USDT", name: "Tether USD" },
  So11111111111111111111111111111111111111112: { symbol: "WSOL", name: "Wrapped SOL" },
  JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN: { symbol: "JUP", name: "Jupiter" },
  DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263: { symbol: "BONK", name: "Bonk" },
};

// Compact pure-TS Keccak-256 for EIP-137 ENS / Basename namehash (zero external deps)
const KECCAK_RC: bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROT = [
  0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];
const KECCAK_PI = [
  0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
];
const MASK_64 = 0xffffffffffffffffn;

function rotl64(x: bigint, n: number): bigint {
  if (n === 0) return x;
  return ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK_64;
}

export function keccak256Bytes(input: Uint8Array): Buffer {
  const rate = 136;
  const paddedLen = Math.ceil((input.length + 1) / rate) * rate;
  const buf = Buffer.alloc(paddedLen, 0);
  buf.set(input, 0);
  buf[input.length] ^= 0x01;
  buf[paddedLen - 1] ^= 0x80;

  const state = new Array<bigint>(25).fill(0n);
  for (let offset = 0; offset < paddedLen; offset += rate) {
    for (let i = 0; i < 17; i++) {
      state[i] ^= buf.readBigUInt64LE(offset + i * 8);
    }
    for (let round = 0; round < 24; round++) {
      const c = new Array<bigint>(5);
      for (let x = 0; x < 5; x++) {
        c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
      }
      const d = new Array<bigint>(5);
      for (let x = 0; x < 5; x++) {
        d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1);
      }
      for (let i = 0; i < 25; i++) {
        state[i] = (state[i] ^ d[i % 5]) & MASK_64;
      }
      const b = new Array<bigint>(25);
      for (let i = 0; i < 25; i++) {
        b[KECCAK_PI[i]] = rotl64(state[i], KECCAK_ROT[i]);
      }
      for (let y = 0; y < 5; y++) {
        const base = y * 5;
        for (let x = 0; x < 5; x++) {
          state[base + x] =
            (b[base + x] ^ ((~b[base + ((x + 1) % 5)] & MASK_64) & b[base + ((x + 2) % 5)])) &
            MASK_64;
        }
      }
      state[0] = (state[0] ^ KECCAK_RC[round]) & MASK_64;
    }
  }

  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) {
    out.writeBigUInt64LE(state[i], i * 8);
  }
  return out;
}

function ensNamehash(name: string): string {
  let node: Uint8Array = Buffer.alloc(32, 0);
  const clean = name.trim().toLowerCase().replace(/\.$/, "");
  if (!clean) return `0x${Buffer.from(node).toString("hex")}`;
  const labels = clean.split(".").reverse();
  for (const label of labels) {
    const labelHash = keccak256Bytes(Buffer.from(label, "utf8"));
    const combined = Buffer.concat([Buffer.from(node), labelHash]);
    node = keccak256Bytes(combined);
  }
  return `0x${Buffer.from(node).toString("hex")}`;
}

function formatUnitsExact(raw: bigint, decimals: number): string {
  if (decimals <= 0) return raw.toString();
  const base = 10n ** BigInt(decimals);
  const whole = raw / base;
  const frac = (raw % base).toString().padStart(decimals, "0").replace(/0+$/, "");
  return frac ? `${whole.toString()}.${frac}` : whole.toString();
}

function decodeUint256(hex: unknown): bigint {
  if (typeof hex !== "string" || !hex.startsWith("0x") || hex === "0x") {
    return 0n;
  }
  try {
    return BigInt(hex);
  } catch {
    return 0n;
  }
}

function parseAddressSlot(hexWord: unknown): string | null {
  if (typeof hexWord !== "string" || !hexWord.startsWith("0x") || hexWord.length < 42) {
    return null;
  }
  const clean = hexWord.slice(2).padStart(64, "0");
  const addrHex = clean.slice(24).toLowerCase();
  if (/^0{40}$/.test(addrHex)) {
    return null;
  }
  return `0x${addrHex}`;
}

async function callEvmRpcBatch(
  rpcUrls: string[],
  calls: Array<{ id: number; method: string; params: unknown[] }>
): Promise<{ results: Map<number, unknown>; rpcUrl: string; latencyMs: number }> {
  let lastErr = "unknown_rpc_error";
  for (const rpcUrl of rpcUrls) {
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
  throw new Error(`All EVM RPC endpoints failed (${lastErr})`);
}

async function resolveEnsOrBasename(
  rawName: string,
  sources: SourceAttribution[]
): Promise<string> {
  const normalized = rawName.trim().toLowerCase();
  if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(normalized) || !normalized.endsWith(".eth")) {
    throw new InputValidationError(
      "invalid_evm_address",
      "Base address must be a 40-hex 0x-prefixed EVM address or a valid .eth / .base.eth name"
    );
  }
  const node = ensNamehash(normalized);
  const nodeHexNoPrefix = node.slice(2);

  // 1. If *.base.eth, resolve directly on Base L2 Resolver first
  if (normalized.endsWith(".base.eth")) {
    try {
      const { results, rpcUrl, latencyMs } = await callEvmRpcBatch(BASE_RPC_URLS, [
        {
          id: 1,
          method: "eth_call",
          params: [{ to: BASENAME_L2_RESOLVER, data: `0x3b3b57de${nodeHexNoPrefix}` }, "latest"],
        },
      ]);
      sources.push({
        source: `basename_l2_resolver:${new URL(rpcUrl).hostname}`,
        ok: true,
        latency_ms: latencyMs,
      });
      const resolved = parseAddressSlot(results.get(1));
      if (resolved) return resolved;
    } catch (err) {
      sources.push({
        source: "basename_l2_resolver",
        ok: false,
        latency_ms: 0,
        note: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // 2. Fallback / standard .eth resolution via Ethereum Mainnet ENS Registry
  try {
    const step1 = await callEvmRpcBatch(ETH_MAINNET_RPC_URLS, [
      {
        id: 1,
        method: "eth_call",
        params: [{ to: ENS_REGISTRY_MAINNET, data: `0x0178b8bf${nodeHexNoPrefix}` }, "latest"],
      },
    ]);
    const resolverAddr = parseAddressSlot(step1.results.get(1));
    if (resolverAddr) {
      const step2 = await callEvmRpcBatch([step1.rpcUrl, ...ETH_MAINNET_RPC_URLS], [
        {
          id: 2,
          method: "eth_call",
          params: [{ to: resolverAddr, data: `0x3b3b57de${nodeHexNoPrefix}` }, "latest"],
        },
      ]);
      sources.push({
        source: `ens_mainnet_registry:${new URL(step2.rpcUrl).hostname}`,
        ok: true,
        latency_ms: step1.latencyMs + step2.latencyMs,
      });
      const resolved = parseAddressSlot(step2.results.get(2));
      if (resolved) return resolved;
    }
  } catch (err) {
    sources.push({
      source: "ens_mainnet_registry",
      ok: false,
      latency_ms: 0,
      note: err instanceof Error ? err.message : String(err),
    });
  }

  throw new InputValidationError(
    "unresolvable_ens_name",
    `Could not resolve ENS/Basename '${normalized}' to an EVM address`
  );
}

async function callSolanaRpcWithSlot<T>(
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

export async function analyzeWalletIntel(chainRaw?: string, addressRaw?: string) {
  const chain = sanitizeQueryScalar(chainRaw).toLowerCase();
  const addressInput = sanitizeQueryScalar(addressRaw);

  if (chain !== "base" && chain !== "solana") {
    throw new InputValidationError(
      "invalid_chain",
      "Query parameter 'chain' must be either 'base' or 'solana'"
    );
  }
  if (!addressInput) {
    throw new InputValidationError(
      "missing_address",
      "Query parameter 'address' is required"
    );
  }

  if (chain === "base") {
    const cacheKey = `base:${addressInput.toLowerCase()}`;
    const cached = readWalletIntelCache<Awaited<ReturnType<typeof analyzeBaseWallet>>>(cacheKey);
    if (cached) return cached;
    const fresh = await analyzeBaseWallet(addressInput);
    writeWalletIntelCache(cacheKey, fresh);
    return fresh;
  }

  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(addressInput)) {
    throw new InputValidationError(
      "invalid_solana_address",
      "Solana wallet address must be a valid base58 public key (32-44 chars)"
    );
  }
  const cacheKey = `solana:${addressInput}`;
  const cached = readWalletIntelCache<Awaited<ReturnType<typeof analyzeSolanaWallet>>>(cacheKey);
  if (cached) return cached;
  const fresh = await analyzeSolanaWallet(addressInput);
  writeWalletIntelCache(cacheKey, fresh);
  return fresh;
}

async function analyzeBaseWallet(addressOrName: string) {
  const sources: SourceAttribution[] = [];
  const flags: RiskFlag[] = [];

  let address = addressOrName;
  let resolvedFromName: string | null = null;
  if (!/^0x[0-9a-fA-F]{40}$/.test(addressOrName)) {
    if (addressOrName.toLowerCase().endsWith(".eth")) {
      resolvedFromName = addressOrName.toLowerCase();
      address = await resolveEnsOrBasename(addressOrName, sources);
    } else {
      throw new InputValidationError(
        "invalid_evm_address",
        "Base address must be a 40-hex-character 0x-prefixed EVM address or .eth / .base.eth name"
      );
    }
  }

  // Step 1: Fetch exact latest block header so all state queries share a deterministic block anchor
  const blockBatch = await callEvmRpcBatch(BASE_RPC_URLS, [
    { id: 1, method: "eth_getBlockByNumber", params: ["latest", false] },
  ]);
  const latestBlock = blockBatch.results.get(1) as
    | { number?: string; hash?: string; timestamp?: string }
    | undefined;
  const blockTag =
    typeof latestBlock?.number === "string" && latestBlock.number.startsWith("0x")
      ? latestBlock.number
      : "latest";
  const blockNumber =
    typeof latestBlock?.number === "string"
      ? Number.parseInt(latestBlock.number, 16)
      : null;
  const blockTimestampSec =
    typeof latestBlock?.timestamp === "string"
      ? Number.parseInt(latestBlock.timestamp, 16)
      : null;

  const paddedAddr = address.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  const balanceCallData = `0x70a08231${paddedAddr}`;

  const rpcCalls: Array<{ id: number; method: string; params: unknown[] }> = [
    { id: 1, method: "eth_getBalance", params: [address, blockTag] },
    { id: 2, method: "eth_getTransactionCount", params: [address, blockTag] },
    { id: 3, method: "eth_getCode", params: [address, blockTag] },
    { id: 4, method: "eth_getStorageAt", params: [address, EIP1967_IMPL_SLOT, blockTag] },
    ...BASE_TRACKED_TOKENS.map((tok, idx) => ({
      id: 10 + idx,
      method: "eth_call",
      params: [{ to: tok.address, data: balanceCallData }, blockTag],
    })),
  ];

  // Try block-pinned batch on the same RPC; fallback to "latest" if a node pruned the 1s-old block
  let stateBatch: { results: Map<number, unknown>; rpcUrl: string; latencyMs: number };
  try {
    stateBatch = await callEvmRpcBatch([blockBatch.rpcUrl, ...BASE_RPC_URLS], rpcCalls);
    if (!stateBatch.results.has(1)) {
      throw new Error("missing_pinned_block_state");
    }
  } catch {
    const latestCalls = rpcCalls.map((c) => ({
      ...c,
      params: [c.params[0], "latest"],
    }));
    stateBatch = await callEvmRpcBatch(BASE_RPC_URLS, latestCalls);
  }

  sources.push({
    source: `base_rpc:${new URL(stateBatch.rpcUrl).hostname}`,
    ok: true,
    latency_ms: blockBatch.latencyMs + stateBatch.latencyMs,
  });

  const ethWei = decodeUint256(stateBatch.results.get(1));
  const txCount = Number(decodeUint256(stateBatch.results.get(2)));
  const codeHex =
    typeof stateBatch.results.get(3) === "string" ? (stateBatch.results.get(3) as string) : "0x";
  const cleanCode = codeHex.replace(/^0x/i, "").toLowerCase();
  const bytecodeBytes = cleanCode.length / 2;

  let accountType: "eoa" | "eip7702_delegated" | "smart_contract" = "eoa";
  let delegatedTo: string | null = null;
  let eip1967Implementation: string | null = null;

  if (bytecodeBytes > 0) {
    if (cleanCode.startsWith("ef0100") && cleanCode.length === 46) {
      accountType = "eip7702_delegated";
      delegatedTo = `0x${cleanCode.slice(6)}`;
      flags.push({
        code: "EIP7702_DELEGATED_ACCOUNT",
        severity: "info",
        detail: `EOA delegates code execution via EIP-7702 to ${delegatedTo}`,
        source: "base_rpc",
      });
    } else {
      accountType = "smart_contract";
      eip1967Implementation = parseAddressSlot(stateBatch.results.get(4));
      if (eip1967Implementation) {
        flags.push({
          code: "UPGRADEABLE_SMART_WALLET",
          severity: "info",
          detail: `Smart account uses EIP-1967 implementation ${eip1967Implementation}`,
          source: "base_rpc",
        });
      }
    }
  }

  const tokenHoldings = BASE_TRACKED_TOKENS.map((tok, idx) => {
    const raw = decodeUint256(stateBatch.results.get(10 + idx));
    return {
      symbol: tok.symbol,
      name: tok.name,
      asset: tok.address,
      decimals: tok.decimals,
      raw: raw.toString(),
      ui: formatUnitsExact(raw, tok.decimals),
      non_zero: raw > 0n,
    };
  });

  const usdcEntry = tokenHoldings[0];
  const usdcRaw = BigInt(usdcEntry.raw);

  if (accountType === "eoa" && txCount === 0 && ethWei === 0n && usdcRaw === 0n) {
    flags.push({
      code: "ZERO_TX_FRESH_ADDRESS",
      severity: "medium",
      detail: "Address has 0 outgoing transactions, 0 ETH, and 0 USDC on Base (verify against address-poisoning typos)",
      source: "base_rpc",
    });
  } else if (txCount === 0 && accountType === "eoa") {
    flags.push({
      code: "ZERO_OUTGOING_NONCE",
      severity: "info",
      detail: "EOA has 0 outgoing transactions on Base (receive-only or gasless EIP-3009 wallet)",
      source: "base_rpc",
    });
  }

  if (usdcRaw === 0n) {
    flags.push({
      code: "EMPTY_USDC_BALANCE",
      severity: "low",
      detail: "Wallet holds 0 Base USDC and cannot currently pay x402 USDC endpoints on eip155:8453",
      source: "base_rpc",
    });
  }

  const sanctions = screenOfacAddress(address);
  sources.push({
    source: `ofac_sdn (${sanctions.list_version})`,
    ok: true,
    latency_ms: 0,
  });
  if (sanctions.hit) {
    flags.push({
      code: "OFAC_SANCTIONED_ADDRESS",
      severity: "critical",
      detail: `Address matches US Treasury OFAC SDN digital-currency sanctions list (${sanctions.list_version})`,
      source: "ofac_sdn",
    });
  }

  const decision = computeWalletDecision({
    chain: "base",
    address,
    sanctions,
    flags,
    usdcUi: usdcEntry.ui,
    canPay: usdcRaw >= 1000n,
    readyToReceive: true,
  });

  return {
    ok: true,
    chain: "base" as const,
    network: BASE_NETWORK_CAIP2,
    address,
    resolved_from_name: resolvedFromName,
    verdict: decision.verdict,
    summary: decision.summary,
    sanctions,
    anchor: {
      block_number: blockNumber,
      block_hash: latestBlock?.hash ?? null,
      block_timestamp:
        blockTimestampSec !== null ? new Date(blockTimestampSec * 1000).toISOString() : null,
    },
    account: {
      type: accountType,
      is_contract: accountType === "smart_contract",
      bytecode_bytes: bytecodeBytes,
      tx_count: txCount,
      delegated_to: delegatedTo,
      eip1967_implementation: eip1967Implementation,
    },
    native_balance: {
      symbol: "ETH",
      decimals: 18,
      raw: ethWei.toString(),
      ui: formatUnitsExact(ethWei, 18),
    },
    usdc_balance: {
      symbol: "USDC",
      asset: BASE_USDC_ADDRESS,
      decimals: 6,
      raw: usdcEntry.raw,
      ui: usdcEntry.ui,
    },
    token_holdings: tokenHoldings.filter((t) => t.non_zero),
    tracked_tokens_checked: BASE_TRACKED_TOKENS.map((t) => t.symbol),
    x402_readiness: {
      can_pay_x402_usdc: usdcRaw >= 1000n,
      ready_to_receive_usdc: true,
      gasless_eip3009_supported: true,
      calls_covered_at_0_005_usdc: Number(usdcRaw / 5000n),
      calls_covered_at_0_01_usdc: Number(usdcRaw / 10000n),
    },
    hygiene_flags: flags,
    sources,
  };
}

interface ParsedSplAccount {
  pubkey: string;
  account: {
    data: {
      parsed?: {
        info?: {
          mint?: string;
          state?: string;
          tokenAmount?: {
            amount?: string;
            decimals?: number;
            uiAmountString?: string;
          };
        };
      };
    };
  };
}

async function analyzeSolanaWallet(address: string) {
  const sources: SourceAttribution[] = [];
  const flags: RiskFlag[] = [];

  const [acctSettled, splSettled, tok22Settled, sigsSettled] = await Promise.allSettled([
    callSolanaRpcWithSlot<{
      context: { slot: number };
      value: {
        lamports: number;
        owner: string;
        executable: boolean;
        space?: number;
        data?: [string, string];
      } | null;
    }>("getAccountInfo", [address, { encoding: "base64" }]),
    callSolanaRpcWithSlot<{
      context: { slot: number };
      value: ParsedSplAccount[];
    }>("getTokenAccountsByOwner", [
      address,
      { programId: SPL_TOKEN_PROGRAM },
      { encoding: "jsonParsed" },
    ]),
    callSolanaRpcWithSlot<{
      context: { slot: number };
      value: ParsedSplAccount[];
    }>("getTokenAccountsByOwner", [
      address,
      { programId: SPL_TOKEN_2022_PROGRAM },
      { encoding: "jsonParsed" },
    ]),
    callSolanaRpcWithSlot<
      Array<{
        signature: string;
        slot: number;
        blockTime?: number | null;
        err: unknown;
      }>
    >("getSignaturesForAddress", [address, { limit: 10 }]),
  ]);

  if (acctSettled.status !== "fulfilled") {
    throw new Error(
      `Solana getAccountInfo failed: ${
        acctSettled.reason instanceof Error
          ? acctSettled.reason.message
          : String(acctSettled.reason)
      }`
    );
  }

  sources.push({
    source: `solana_rpc:getAccountInfo(${new URL(acctSettled.value.rpcUrl).hostname})`,
    ok: true,
    latency_ms: acctSettled.value.latencyMs,
  });

  const slot = acctSettled.value.result.context.slot;
  const acctVal = acctSettled.value.result.value;
  const lamports = BigInt(acctVal?.lamports ?? 0);
  const ownerProgram = acctVal?.owner ?? null;
  const executable = Boolean(acctVal?.executable);
  const initializedOnChain = acctVal !== null;

  let accountType: "system_wallet" | "uninitialized" | "program_executable" | "program_owned_account" =
    "uninitialized";
  if (acctVal) {
    if (executable) {
      accountType = "program_executable";
    } else if (ownerProgram === SYSTEM_PROGRAM) {
      accountType = "system_wallet";
    } else {
      accountType = "program_owned_account";
    }
  }

  const holdings: Array<{
    symbol: string | null;
    name: string | null;
    mint: string;
    token_account: string;
    program: "spl-token" | "token-2022";
    decimals: number;
    raw: string;
    ui: string;
    state: string;
  }> = [];

  let usdcAtaInitialized = false;
  let usdcRaw = 0n;
  let usdcTokenAccount: string | null = null;

  const collectSpl = (
    items: ParsedSplAccount[],
    programLabel: "spl-token" | "token-2022"
  ) => {
    for (const item of items) {
      const info = item.account?.data?.parsed?.info;
      const mint = info?.mint;
      const amtStr = info?.tokenAmount?.amount || "0";
      const decimals = typeof info?.tokenAmount?.decimals === "number" ? info.tokenAmount.decimals : 0;
      if (!mint) continue;
      let raw = 0n;
      try {
        raw = BigInt(amtStr);
      } catch {
        raw = 0n;
      }
      if (mint === SOLANA_USDC_MINT) {
        usdcAtaInitialized = true;
        usdcRaw += raw;
        if (!usdcTokenAccount) usdcTokenAccount = item.pubkey;
      }
      if (raw > 0n) {
        const known = KNOWN_SOLANA_MINTS[mint];
        holdings.push({
          symbol: known?.symbol ?? null,
          name: known?.name ?? null,
          mint,
          token_account: item.pubkey,
          program: programLabel,
          decimals,
          raw: raw.toString(),
          ui: info?.tokenAmount?.uiAmountString || formatUnitsExact(raw, decimals),
          state: info?.state || "initialized",
        });
      }
    }
  };

  if (splSettled.status === "fulfilled") {
    sources.push({
      source: "solana_rpc:getTokenAccountsByOwner(spl-token)",
      ok: true,
      latency_ms: splSettled.value.latencyMs,
    });
    collectSpl(splSettled.value.result.value || [], "spl-token");
  } else {
    sources.push({
      source: "solana_rpc:getTokenAccountsByOwner(spl-token)",
      ok: false,
      latency_ms: 0,
      note: String(splSettled.reason),
    });
  }

  if (tok22Settled.status === "fulfilled") {
    sources.push({
      source: "solana_rpc:getTokenAccountsByOwner(token-2022)",
      ok: true,
      latency_ms: tok22Settled.value.latencyMs,
    });
    collectSpl(tok22Settled.value.result.value || [], "token-2022");
  } else {
    sources.push({
      source: "solana_rpc:getTokenAccountsByOwner(token-2022)",
      ok: false,
      latency_ms: 0,
      note: String(tok22Settled.reason),
    });
  }

  let recentSigCount = 0;
  let latestTxAt: string | null = null;
  let latestSignature: string | null = null;
  let recentErrorCount = 0;

  if (sigsSettled.status === "fulfilled") {
    sources.push({
      source: "solana_rpc:getSignaturesForAddress",
      ok: true,
      latency_ms: sigsSettled.value.latencyMs,
    });
    const sigs = Array.isArray(sigsSettled.value.result) ? sigsSettled.value.result : [];
    recentSigCount = sigs.length;
    if (sigs.length > 0) {
      latestSignature = sigs[0].signature;
      latestTxAt =
        typeof sigs[0].blockTime === "number"
          ? new Date(sigs[0].blockTime * 1000).toISOString()
          : null;
      recentErrorCount = sigs.filter((s) => s.err !== null).length;
    }
  } else {
    sources.push({
      source: "solana_rpc:getSignaturesForAddress",
      ok: false,
      latency_ms: 0,
      note: String(sigsSettled.reason),
    });
  }

  if (!initializedOnChain && !usdcAtaInitialized) {
    flags.push({
      code: "UNINITIALIZED_ACCOUNT",
      severity: "medium",
      detail: "Solana account has 0 SOL lamports and no initialized USDC ATA on-chain",
      source: "solana_rpc",
    });
  }
  if (!usdcAtaInitialized) {
    flags.push({
      code: "UNINITIALIZED_SOLANA_USDC_ATA",
      severity: "low",
      detail:
        "Wallet has no initialized SPL USDC Associated Token Account (~0.00204 SOL rent needed before receiving Solana x402 USDC)",
      source: "solana_rpc",
    });
  } else if (usdcRaw === 0n) {
    flags.push({
      code: "EMPTY_USDC_BALANCE",
      severity: "low",
      detail: "Solana USDC ATA is initialized but holds 0 USDC",
      source: "solana_rpc",
    });
  }
  if (executable) {
    flags.push({
      code: "PROGRAM_EXECUTABLE_ACCOUNT",
      severity: "medium",
      detail: "Address is an executable Solana program rather than a standard wallet",
      source: "solana_rpc",
    });
  }
  if (recentSigCount === 0) {
    flags.push({
      code: "ZERO_RECENT_SIGNATURES",
      severity: "info",
      detail: "No recent transaction signatures observed for this Solana address",
      source: "solana_rpc",
    });
  }

  const sanctions = screenOfacAddress(address);
  sources.push({
    source: `ofac_sdn (${sanctions.list_version})`,
    ok: true,
    latency_ms: 0,
  });
  if (sanctions.hit) {
    flags.push({
      code: "OFAC_SANCTIONED_ADDRESS",
      severity: "critical",
      detail: `Address matches US Treasury OFAC SDN digital-currency sanctions list (${sanctions.list_version})`,
      source: "ofac_sdn",
    });
  }

  const usdcUi = formatUnitsExact(usdcRaw, 6);
  const decision = computeWalletDecision({
    chain: "solana",
    address,
    sanctions,
    flags,
    usdcUi,
    canPay: usdcAtaInitialized && usdcRaw >= 1000n,
    readyToReceive: usdcAtaInitialized,
  });

  return {
    ok: true,
    chain: "solana" as const,
    network: SOLANA_NETWORK_CAIP2,
    address,
    resolved_from_name: null,
    verdict: decision.verdict,
    summary: decision.summary,
    sanctions,
    anchor: {
      slot,
    },
    account: {
      type: accountType,
      initialized_on_chain: initializedOnChain,
      owner_program: ownerProgram,
      executable,
      recent_signatures_sampled: recentSigCount,
      recent_failed_tx_count: recentErrorCount,
      latest_signature: latestSignature,
      latest_tx_timestamp: latestTxAt,
    },
    native_balance: {
      symbol: "SOL",
      decimals: 9,
      raw: lamports.toString(),
      ui: formatUnitsExact(lamports, 9),
    },
    usdc_balance: {
      symbol: "USDC",
      asset: SOLANA_USDC_MINT,
      token_account: usdcTokenAccount,
      ata_initialized: usdcAtaInitialized,
      decimals: 6,
      raw: usdcRaw.toString(),
      ui: usdcUi,
    },
    token_holdings: holdings.slice(0, 25),
    total_nonzero_spl_holdings: holdings.length,
    x402_readiness: {
      can_pay_x402_usdc: usdcAtaInitialized && usdcRaw >= 1000n,
      usdc_ata_initialized: usdcAtaInitialized,
      ready_to_receive_usdc: usdcAtaInitialized,
      calls_covered_at_0_005_usdc: Number(usdcRaw / 5000n),
      calls_covered_at_0_01_usdc: Number(usdcRaw / 10000n),
    },
    hygiene_flags: flags,
    sources,
  };
}
