import fs from "node:fs/promises";
import path from "node:path";
import { facilitator as payaiFacilitator } from "@payai/facilitator";
import {
  declareDiscoveryExtension,
  validateDiscoveryExtension,
} from "@x402/extensions/bazaar";
import type { Context } from "hono";
import {
  BASE_NETWORK_CAIP2,
  BASE_NETWORK_V1,
  BASE_USDC_ADDRESS,
  EVM_WALLET,
  FACILITATOR_URL,
  getFacilitatorLiveStatus,
  PAYMENTS_LOG_PATH,
  resolvePublicBaseUrl,
  SERVICE_NAME,
  SOLANA_NETWORK_CAIP2,
  SOLANA_NETWORK_V1,
  SOLANA_USDC_MINT,
  SOLANA_WALLET,
} from "./config.js";
import { InputValidationError } from "./endpoints/tokenRisk.js";
import { SsrfBlockedError } from "./ssrf.js";

export interface PaidRouteSpec {
  path: string;
  method: "GET";
  priceUsd: string;
  amountAtomic: string;
  summary: string;
  description: string;
  tags: string[];
  exampleQuery: string;
  bazaarExtensions: Record<string, unknown>;
}

function buildValidatedBazaarExtension(
  config: Parameters<typeof declareDiscoveryExtension>[0]
): Record<string, unknown> {
  const declared = declareDiscoveryExtension(config) as unknown as {
    bazaar: {
      info: { input: Record<string, unknown>; output?: Record<string, unknown> };
      schema: Record<string, unknown>;
    };
  };
  declared.bazaar.info.input.method = "GET";
  const validation = validateDiscoveryExtension(
    declared.bazaar as Parameters<typeof validateDiscoveryExtension>[0]
  );
  if (!validation.valid) {
    throw new Error(
      `Invalid Bazaar discovery extension: ${(validation.errors || []).join("; ")}`
    );
  }
  return declared as unknown as Record<string, unknown>;
}

export const PAID_ROUTES: Record<string, PaidRouteSpec> = {
  "/api/v1/token-risk": {
    path: "/api/v1/token-risk",
    method: "GET",
    priceUsd: "0.01",
    amountAtomic: "10000",
    summary: "Real-time Base & Solana token/contract risk & security analyzer",
    description:
      "Deterministic on-chain + public security API token risk analysis for Base (eip155:8453) and Solana Mainnet. Inspects contract bytecode, EIP-1967/1822/1167 proxy slots, ERC-20/SPL metadata, mint & freeze authorities, top-10 holder concentration, Sourcify verification, GoPlus security flags, RugCheck summary, and DexScreener liquidity.",
    tags: ["security", "token-risk", "base", "solana", "defi", "smart-contracts"],
    exampleQuery: "chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    bazaarExtensions: buildValidatedBazaarExtension({
      input: {
        chain: "base",
        address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      },
      inputSchema: {
        properties: {
          chain: {
            type: "string",
            enum: ["base", "solana"],
            description: "Target blockchain ('base' or 'solana')",
          },
          address: {
            type: "string",
            description: "0x-prefixed Base ERC-20 address or base58 Solana SPL mint address",
          },
        },
        required: ["chain", "address"],
      },
      output: {
        example: {
          ok: true,
          chain: "base",
          network: "eip155:8453",
          address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          risk_score: 10,
          risk_level: "low",
          risk_flags: [
            {
              code: "UPGRADEABLE_PROXY",
              severity: "low",
              detail: "Contract uses upgradeable proxy storage",
              source: "base_rpc",
            },
          ],
          onchain: {
            is_contract: true,
            bytecode_bytes: 794,
            token: { name: "USD Coin", symbol: "USDC", decimals: 6 },
          },
          enrichment: {},
          sources: [{ source: "base_rpc", ok: true, latency_ms: 48 }],
        },
        schema: {
          type: "object",
          properties: {
            ok: { type: "boolean" },
            chain: { type: "string", enum: ["base", "solana"] },
            network: { type: "string" },
            address: { type: "string" },
            risk_score: { type: "number" },
            risk_level: { type: "string", enum: ["low", "medium", "high", "critical"] },
            risk_flags: { type: "array" },
            onchain: { type: "object" },
            enrichment: { type: "object" },
            sources: { type: "array" },
          },
          required: ["ok", "chain", "address", "risk_score", "risk_level", "risk_flags", "onchain", "sources"],
        },
      },
    }),
  },
  "/api/v1/extract": {
    path: "/api/v1/extract",
    method: "GET",
    priceUsd: "0.005",
    amountAtomic: "5000",
    summary: "SSRF-safe URL-to-clean-Markdown extractor with /llms.txt discovery",
    description:
      "Fetches any public HTTP/HTTPS webpage (blocking loopback, RFC1918, metadata IPs, and unsafe redirects), extracts clean GitHub-flavored Markdown with absolute URLs, title, canonical URL, HTTP status, redirect chain, word/byte counts, and checks whether the origin publishes /llms.txt.",
    tags: ["markdown", "web-extraction", "scraper", "llms-txt", "agent-tools"],
    exampleQuery: "url=https%3A%2F%2Fexample.com",
    bazaarExtensions: buildValidatedBazaarExtension({
      input: {
        url: "https://example.com",
      },
      inputSchema: {
        properties: {
          url: {
            type: "string",
            description: "Public http:// or https:// URL to extract into clean Markdown",
          },
        },
        required: ["url"],
      },
      output: {
        example: {
          ok: true,
          requested_url: "https://example.com",
          final_url: "https://example.com/",
          canonical_url: "https://example.com/",
          http_status: 200,
          title: "Example Domain",
          redirect_chain: [],
          byte_count: 1256,
          word_count: 28,
          llms_txt: { checked: true, present: false, url: "https://example.com/llms.txt", http_status: 404 },
          markdown: "# Example Domain\n\nThis domain is for use in illustrative examples in documents.",
        },
        schema: {
          type: "object",
          properties: {
            ok: { type: "boolean" },
            requested_url: { type: "string" },
            final_url: { type: "string" },
            canonical_url: { type: "string" },
            http_status: { type: "integer" },
            title: { type: ["string", "null"] },
            redirect_chain: { type: "array" },
            byte_count: { type: "integer" },
            word_count: { type: "integer" },
            llms_txt: { type: "object" },
            markdown: { type: "string" },
          },
          required: ["ok", "final_url", "http_status", "byte_count", "word_count", "llms_txt", "markdown"],
        },
      },
    }),
  },
  "/api/v1/verify-endpoint": {
    path: "/api/v1/verify-endpoint",
    method: "GET",
    priceUsd: "0.005",
    amountAtomic: "5000",
    summary: "Live diagnostic probe for x402, MCP, A2A, and Nostr agent endpoints",
    description:
      "SSRF-safe live verification probe for AI agent services. Reports TLS certificate validity & expiry, HTTP status, TTFB ms, /llms.txt & /.well-known/x402.json & /.well-known/agent.json & /.well-known/nostr.json presence, parsed HTTP 402 x402 v1/v2 payment requirements, PayAI Bazaar schema validation, and actionable warnings.",
    tags: ["x402", "mcp", "a2a", "nostr", "diagnostics", "verification"],
    exampleQuery: "url=https%3A%2F%2Fneonlive.surge.sh%2F.well-known%2Fnostr.json",
    bazaarExtensions: buildValidatedBazaarExtension({
      input: {
        url: "https://neonlive.surge.sh/.well-known/nostr.json",
      },
      inputSchema: {
        properties: {
          url: {
            type: "string",
            description: "Public http:// or https:// agent endpoint URL to probe and validate",
          },
        },
        required: ["url"],
      },
      output: {
        example: {
          ok: true,
          requested_url: "https://neonlive.surge.sh/.well-known/nostr.json",
          final_url: "https://neonlive.surge.sh/.well-known/nostr.json",
          http_status: 200,
          ttfb_ms: 145,
          tls: { checked: true, valid: true, authorized: true, days_remaining: 72 },
          protocols_detected: ["nostr-nip05"],
          warnings: [],
        },
        schema: {
          type: "object",
          properties: {
            ok: { type: "boolean" },
            requested_url: { type: "string" },
            final_url: { type: "string" },
            http_status: { type: "integer" },
            ttfb_ms: { type: "integer" },
            tls: { type: "object" },
            protocols_detected: { type: "array" },
            discovery: { type: "object" },
            x402: { type: ["object", "null"] },
            warnings: { type: "array" },
          },
          required: ["ok", "final_url", "http_status", "ttfb_ms", "tls", "protocols_detected", "warnings"],
        },
      },
    }),
  },
};

export interface PaymentRequirementV2 {
  scheme: "exact";
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra?: Record<string, unknown>;
}

export interface FacilitatorVerifyOutcome {
  isValid: boolean;
  invalidReason?: string;
  payer?: string;
  extensionResponses?: Record<string, unknown> | null;
  httpStatus: number;
}

export interface FacilitatorSettleOutcome {
  success: boolean;
  errorReason?: string;
  transaction: string;
  network: string;
  payer?: string;
  extensionResponses?: Record<string, unknown> | null;
  httpStatus: number;
}

export interface FacilitatorDriver {
  verify(
    x402Version: number,
    paymentPayload: Record<string, unknown>,
    paymentRequirements: Record<string, unknown>
  ): Promise<FacilitatorVerifyOutcome>;
  settle(
    x402Version: number,
    paymentPayload: Record<string, unknown>,
    paymentRequirements: Record<string, unknown>
  ): Promise<FacilitatorSettleOutcome>;
}

function decodeExtensionResponsesHeader(headerVal: string | null): Record<string, unknown> | null {
  if (!headerVal) return null;
  try {
    const str = Buffer.from(headerVal.trim(), "base64").toString("utf8");
    return JSON.parse(str) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function createHttpFacilitatorDriver(baseUrl = FACILITATOR_URL): FacilitatorDriver {
  const getHeaders = async (endpoint: "verify" | "settle"): Promise<Record<string, string>> => {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (process.env.PAYAI_API_KEY_ID && process.env.PAYAI_API_KEY_SECRET) {
      try {
        if (payaiFacilitator.createAuthHeaders) {
          const auth = await payaiFacilitator.createAuthHeaders();
          Object.assign(headers, auth[endpoint] || {});
        }
      } catch {
        // continue unauthenticated if optional key helper fails
      }
    }
    return headers;
  };

  return {
    async verify(x402Version, paymentPayload, paymentRequirements) {
      const headers = await getHeaders("verify");
      const res = await fetch(`${baseUrl}/verify`, {
        method: "POST",
        signal: AbortSignal.timeout(15000),
        headers,
        body: JSON.stringify({
          x402Version,
          paymentPayload,
          paymentRequirements,
        }),
      });
      const extResp = decodeExtensionResponsesHeader(res.headers.get("extension-responses"));
      let body: Record<string, unknown> = {};
      try {
        body = (await res.json()) as Record<string, unknown>;
      } catch {
        body = {};
      }
      if (!res.ok) {
        return {
          isValid: false,
          invalidReason:
            typeof body.invalidReason === "string"
              ? body.invalidReason
              : typeof body.error === "string"
              ? body.error
              : typeof body.detail === "string"
              ? body.detail
              : `facilitator_verify_http_${res.status}`,
          extensionResponses: extResp,
          httpStatus: res.status,
        };
      }
      return {
        isValid: Boolean(body.isValid),
        invalidReason: typeof body.invalidReason === "string" ? body.invalidReason : undefined,
        payer: typeof body.payer === "string" ? body.payer : undefined,
        extensionResponses: extResp,
        httpStatus: res.status,
      };
    },

    async settle(x402Version, paymentPayload, paymentRequirements) {
      const headers = await getHeaders("settle");
      const res = await fetch(`${baseUrl}/settle`, {
        method: "POST",
        signal: AbortSignal.timeout(25000),
        headers,
        body: JSON.stringify({
          x402Version,
          paymentPayload,
          paymentRequirements,
        }),
      });
      const extResp = decodeExtensionResponsesHeader(res.headers.get("extension-responses"));
      let body: Record<string, unknown> = {};
      try {
        body = (await res.json()) as Record<string, unknown>;
      } catch {
        body = {};
      }
      if (!res.ok) {
        return {
          success: false,
          errorReason:
            typeof body.errorReason === "string"
              ? body.errorReason
              : typeof body.error === "string"
              ? body.error
              : `facilitator_settle_http_${res.status}`,
          transaction: typeof body.transaction === "string" ? body.transaction : "",
          network:
            typeof body.network === "string"
              ? body.network
              : String(paymentRequirements.network || ""),
          payer: typeof body.payer === "string" ? body.payer : undefined,
          extensionResponses: extResp,
          httpStatus: res.status,
        };
      }
      return {
        success: Boolean(body.success),
        errorReason: typeof body.errorReason === "string" ? body.errorReason : undefined,
        transaction: typeof body.transaction === "string" ? body.transaction : "",
        network:
          typeof body.network === "string"
            ? body.network
            : String(paymentRequirements.network || ""),
        payer: typeof body.payer === "string" ? body.payer : undefined,
        extensionResponses: extResp,
        httpStatus: res.status,
      };
    },
  };
}

export interface SanitizedPaymentLogEntry {
  timestamp: string;
  route: string;
  x402_version: number | null;
  network: string | null;
  amount_atomic: string;
  price_usd: string;
  payer: string | null;
  status:
    | "invalid_payment_header"
    | "unsupported_payment_option"
    | "verify_failed"
    | "rejected_input_before_settle"
    | "blocked_ssrf_before_settle"
    | "handler_error_before_settle"
    | "settle_failed"
    | "settled";
  reason?: string;
  transaction?: string | null;
  extension_responses?: Record<string, unknown> | null;
  latency_ms: number;
}

export async function appendPaymentAuditLog(
  entry: SanitizedPaymentLogEntry,
  logPath = PAYMENTS_LOG_PATH
): Promise<void> {
  try {
    await fs.mkdir(path.dirname(logPath), { recursive: true });
    await fs.appendFile(logPath, JSON.stringify(entry) + "\n", { encoding: "utf8", mode: 0o640 });
  } catch {
    // never crash request path on audit log I/O warning
  }
}

export async function buildPaymentRequiredResponseObj(
  route: PaidRouteSpec,
  publicBaseUrl: string,
  errorMessage = "PAYMENT-SIGNATURE header is required"
) {
  const live = await getFacilitatorLiveStatus();
  const resourceUrl = `${publicBaseUrl}${route.path}`;

  const accepts: PaymentRequirementV2[] = [
    {
      scheme: "exact",
      network: BASE_NETWORK_CAIP2,
      amount: route.amountAtomic,
      asset: BASE_USDC_ADDRESS,
      payTo: EVM_WALLET,
      maxTimeoutSeconds: 300,
      extra: {
        name: "USD Coin",
        version: "2",
      },
    },
  ];

  if (live.solanaExactSupported && live.solanaFeePayer) {
    accepts.push({
      scheme: "exact",
      network: SOLANA_NETWORK_CAIP2,
      amount: route.amountAtomic,
      asset: SOLANA_USDC_MINT,
      payTo: SOLANA_WALLET,
      maxTimeoutSeconds: 300,
      extra: {
        feePayer: live.solanaFeePayer,
      },
    });
  }

  return {
    x402Version: 2,
    error: errorMessage,
    resource: {
      url: resourceUrl,
      description: route.description,
      mimeType: "application/json",
      serviceName: SERVICE_NAME,
      tags: route.tags,
    },
    accepts,
    extensions: route.bazaarExtensions,
  };
}

function buildCanonicalV1Requirement(
  route: PaidRouteSpec,
  v1Network: "base" | "solana",
  resourceUrl: string,
  solanaFeePayer: string | null
): Record<string, unknown> {
  if (v1Network === "base") {
    return {
      scheme: "exact",
      network: BASE_NETWORK_V1,
      maxAmountRequired: route.amountAtomic,
      resource: resourceUrl,
      description: route.description,
      mimeType: "application/json",
      payTo: EVM_WALLET,
      maxTimeoutSeconds: 300,
      asset: BASE_USDC_ADDRESS,
      extra: {
        name: "USD Coin",
        version: "2",
      },
      outputSchema: {
        input: {
          type: "http",
          method: "GET",
          discoverable: true,
        },
      },
    };
  }
  return {
    scheme: "exact",
    network: SOLANA_NETWORK_V1,
    maxAmountRequired: route.amountAtomic,
    resource: resourceUrl,
    description: route.description,
    mimeType: "application/json",
    payTo: SOLANA_WALLET,
    maxTimeoutSeconds: 300,
    asset: SOLANA_USDC_MINT,
    extra: solanaFeePayer ? { feePayer: solanaFeePayer } : {},
    outputSchema: {
      input: {
        type: "http",
        method: "GET",
        discoverable: true,
      },
    },
  };
}

function decodePaymentHeader(rawHeader: string): Record<string, unknown> | null {
  const trimmed = rawHeader.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
    } catch {
      return null;
    }
  }
  try {
    const decoded = Buffer.from(trimmed, "base64").toString("utf8");
    const parsed = JSON.parse(decoded);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function createX402RouteHandler(
  route: PaidRouteSpec,
  businessHandler: (c: Context) => Promise<unknown>,
  options: {
    facilitatorDriver?: FacilitatorDriver;
    paymentsLogPath?: string;
  } = {}
) {
  const driver = options.facilitatorDriver || createHttpFacilitatorDriver();
  const logPath = options.paymentsLogPath || PAYMENTS_LOG_PATH;

  return async (c: Context) => {
    const t0 = performance.now();
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const publicBaseUrl = resolvePublicBaseUrl(reqHost);

    const v2Header = c.req.header("payment-signature");
    const v1Header = c.req.header("x-payment");

    // 1. Unpaid request -> return canonical 402 challenge (supports both GET and HEAD probes)
    if (!v2Header && !v1Header) {
      const challenge = await buildPaymentRequiredResponseObj(route, publicBaseUrl);
      const b64 = Buffer.from(JSON.stringify(challenge), "utf8").toString("base64");
      c.header("PAYMENT-REQUIRED", b64);
      c.header("Cache-Control", "private, no-store");
      c.header(
        "Access-Control-Expose-Headers",
        "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE"
      );
      if (c.req.method === "HEAD") {
        return c.body(null, 402);
      }
      return c.json(challenge, 402);
    }

    // 2. Decode payment header
    const rawHeader = (v2Header || v1Header)!;
    const decodedPayload = decodePaymentHeader(rawHeader);
    if (!decodedPayload) {
      const challenge = await buildPaymentRequiredResponseObj(
        route,
        publicBaseUrl,
        "Malformed base64/JSON payment header"
      );
      const b64 = Buffer.from(JSON.stringify(challenge), "utf8").toString("base64");
      await appendPaymentAuditLog(
        {
          timestamp: new Date().toISOString(),
          route: route.path,
          x402_version: null,
          network: null,
          amount_atomic: route.amountAtomic,
          price_usd: route.priceUsd,
          payer: null,
          status: "invalid_payment_header",
          reason: "malformed_base64_or_json",
          latency_ms: Math.round(performance.now() - t0),
        },
        logPath
      );
      c.header("PAYMENT-REQUIRED", b64);
      c.header("Cache-Control", "private, no-store");
      return c.json(challenge, 400);
    }

    const challenge = await buildPaymentRequiredResponseObj(route, publicBaseUrl);
    const liveStatus = await getFacilitatorLiveStatus();
    const protocolVersion =
      typeof decodedPayload.x402Version === "number"
        ? decodedPayload.x402Version
        : v2Header
        ? 2
        : 1;

    let canonicalRequirements: Record<string, unknown> | null = null;
    let chosenNetwork: string | null = null;
    const payloadToSend: Record<string, unknown> = { ...decodedPayload };

    if (protocolVersion === 2) {
      const accepted = decodedPayload.accepted as Record<string, unknown> | undefined;
      chosenNetwork = typeof accepted?.network === "string" ? accepted.network : null;
      const chosenScheme = typeof accepted?.scheme === "string" ? accepted.scheme : null;
      const match = challenge.accepts.find(
        (a) => a.network === chosenNetwork && a.scheme === chosenScheme
      );
      if (match) {
        canonicalRequirements = match as unknown as Record<string, unknown>;
      }
      // Preserve resource & bazaar extensions for facilitator cataloging if omitted by client
      if (!payloadToSend.resource) {
        payloadToSend.resource = challenge.resource;
      }
      if (!payloadToSend.extensions) {
        payloadToSend.extensions = challenge.extensions;
      }
    } else if (protocolVersion === 1) {
      const netV1 = typeof decodedPayload.network === "string" ? decodedPayload.network : null;
      const schemeV1 = typeof decodedPayload.scheme === "string" ? decodedPayload.scheme : null;
      chosenNetwork = netV1;
      if (schemeV1 === "exact" && (netV1 === "base" || netV1 === "eip155:8453")) {
        canonicalRequirements = buildCanonicalV1Requirement(
          route,
          "base",
          challenge.resource.url,
          liveStatus.solanaFeePayer
        );
      } else if (
        schemeV1 === "exact" &&
        (netV1 === "solana" || netV1 === SOLANA_NETWORK_CAIP2)
      ) {
        canonicalRequirements = buildCanonicalV1Requirement(
          route,
          "solana",
          challenge.resource.url,
          liveStatus.solanaFeePayer
        );
      }
    }

    if (!canonicalRequirements) {
      const errChallenge = await buildPaymentRequiredResponseObj(
        route,
        publicBaseUrl,
        `Unsupported payment network or scheme (${chosenNetwork || "unknown"})`
      );
      const b64 = Buffer.from(JSON.stringify(errChallenge), "utf8").toString("base64");
      await appendPaymentAuditLog(
        {
          timestamp: new Date().toISOString(),
          route: route.path,
          x402_version: protocolVersion,
          network: chosenNetwork,
          amount_atomic: route.amountAtomic,
          price_usd: route.priceUsd,
          payer: null,
          status: "unsupported_payment_option",
          reason: `unsupported_network_or_scheme:${chosenNetwork || "none"}`,
          latency_ms: Math.round(performance.now() - t0),
        },
        logPath
      );
      c.header("PAYMENT-REQUIRED", b64);
      c.header("Cache-Control", "private, no-store");
      return c.json(errChallenge, 402);
    }

    // 3. Verify payment with facilitator
    let verifyRes: FacilitatorVerifyOutcome;
    try {
      verifyRes = await driver.verify(protocolVersion, payloadToSend, canonicalRequirements);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      await appendPaymentAuditLog(
        {
          timestamp: new Date().toISOString(),
          route: route.path,
          x402_version: protocolVersion,
          network: chosenNetwork,
          amount_atomic: route.amountAtomic,
          price_usd: route.priceUsd,
          payer: null,
          status: "verify_failed",
          reason: `facilitator_unreachable:${msg}`,
          latency_ms: Math.round(performance.now() - t0),
        },
        logPath
      );
      return c.json(
        { ok: false, error: "facilitator_verify_error", detail: msg },
        502
      );
    }

    if (!verifyRes.isValid) {
      const failChallenge = await buildPaymentRequiredResponseObj(
        route,
        publicBaseUrl,
        `Payment verification failed: ${verifyRes.invalidReason || "invalid_payment"}`
      );
      const b64 = Buffer.from(JSON.stringify(failChallenge), "utf8").toString("base64");
      await appendPaymentAuditLog(
        {
          timestamp: new Date().toISOString(),
          route: route.path,
          x402_version: protocolVersion,
          network: chosenNetwork,
          amount_atomic: route.amountAtomic,
          price_usd: route.priceUsd,
          payer: verifyRes.payer || null,
          status: "verify_failed",
          reason: verifyRes.invalidReason || "invalid_payment",
          extension_responses: verifyRes.extensionResponses ?? null,
          latency_ms: Math.round(performance.now() - t0),
        },
        logPath
      );
      c.header("PAYMENT-REQUIRED", b64);
      c.header("Cache-Control", "private, no-store");
      return c.json(
        {
          ...failChallenge,
          invalidReason: verifyRes.invalidReason || "invalid_payment",
          extensionResponses: verifyRes.extensionResponses ?? undefined,
        },
        402
      );
    }

    // 4. Execute endpoint handler BEFORE settling so buyers are never charged on bad params, SSRF blocks, or upstream 502s
    let resultPayload: unknown;
    try {
      resultPayload = await businessHandler(c);
    } catch (err) {
      if (err instanceof InputValidationError) {
        await appendPaymentAuditLog(
          {
            timestamp: new Date().toISOString(),
            route: route.path,
            x402_version: protocolVersion,
            network: chosenNetwork,
            amount_atomic: route.amountAtomic,
            price_usd: route.priceUsd,
            payer: verifyRes.payer || null,
            status: "rejected_input_before_settle",
            reason: `${err.code}: ${err.message}`,
            latency_ms: Math.round(performance.now() - t0),
          },
          logPath
        );
        return c.json(
          {
            ok: false,
            error: err.code,
            message: err.message,
            payment_settled: false,
          },
          400
        );
      }
      if (err instanceof SsrfBlockedError) {
        await appendPaymentAuditLog(
          {
            timestamp: new Date().toISOString(),
            route: route.path,
            x402_version: protocolVersion,
            network: chosenNetwork,
            amount_atomic: route.amountAtomic,
            price_usd: route.priceUsd,
            payer: verifyRes.payer || null,
            status: "blocked_ssrf_before_settle",
            reason: `${err.code}: ${err.message}`,
            latency_ms: Math.round(performance.now() - t0),
          },
          logPath
        );
        return c.json(
          {
            ok: false,
            error: "ssrf_blocked",
            reason: err.code,
            message: err.message,
            payment_settled: false,
          },
          403
        );
      }
      const msg = err instanceof Error ? err.message : String(err);
      await appendPaymentAuditLog(
        {
          timestamp: new Date().toISOString(),
          route: route.path,
          x402_version: protocolVersion,
          network: chosenNetwork,
          amount_atomic: route.amountAtomic,
          price_usd: route.priceUsd,
          payer: verifyRes.payer || null,
          status: "handler_error_before_settle",
          reason: msg,
          latency_ms: Math.round(performance.now() - t0),
        },
        logPath
      );
      return c.json(
        {
          ok: false,
          error: "upstream_execution_failed",
          message: msg,
          payment_settled: false,
        },
        502
      );
    }

    // 5. Settle payment with facilitator before returning the paid data
    let settleRes: FacilitatorSettleOutcome;
    try {
      settleRes = await driver.settle(protocolVersion, payloadToSend, canonicalRequirements);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      await appendPaymentAuditLog(
        {
          timestamp: new Date().toISOString(),
          route: route.path,
          x402_version: protocolVersion,
          network: chosenNetwork,
          amount_atomic: route.amountAtomic,
          price_usd: route.priceUsd,
          payer: verifyRes.payer || null,
          status: "settle_failed",
          reason: `facilitator_settle_exception:${msg}`,
          latency_ms: Math.round(performance.now() - t0),
        },
        logPath
      );
      return c.json(
        { ok: false, error: "facilitator_settle_error", detail: msg },
        502
      );
    }

    if (!settleRes.success) {
      const failChallenge = await buildPaymentRequiredResponseObj(
        route,
        publicBaseUrl,
        `Payment settlement failed: ${settleRes.errorReason || "settle_failed"}`
      );
      const b64 = Buffer.from(JSON.stringify(failChallenge), "utf8").toString("base64");
      await appendPaymentAuditLog(
        {
          timestamp: new Date().toISOString(),
          route: route.path,
          x402_version: protocolVersion,
          network: chosenNetwork,
          amount_atomic: route.amountAtomic,
          price_usd: route.priceUsd,
          payer: settleRes.payer || verifyRes.payer || null,
          status: "settle_failed",
          reason: settleRes.errorReason || "settle_failed",
          transaction: settleRes.transaction || null,
          extension_responses: settleRes.extensionResponses ?? verifyRes.extensionResponses ?? null,
          latency_ms: Math.round(performance.now() - t0),
        },
        logPath
      );
      c.header("PAYMENT-REQUIRED", b64);
      c.header("Cache-Control", "private, no-store");
      return c.json(
        {
          ...failChallenge,
          errorReason: settleRes.errorReason || "settle_failed",
        },
        402
      );
    }

    const receiptObj = {
      success: true,
      transaction: settleRes.transaction,
      network: settleRes.network,
      payer: settleRes.payer || verifyRes.payer,
    };
    const receiptB64 = Buffer.from(JSON.stringify(receiptObj), "utf8").toString("base64");
    c.header("PAYMENT-RESPONSE", receiptB64);
    if (protocolVersion === 1) {
      c.header("X-PAYMENT-RESPONSE", receiptB64);
    }
    c.header(
      "Access-Control-Expose-Headers",
      "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE"
    );
    c.header("Cache-Control", "private, no-store");

    await appendPaymentAuditLog(
      {
        timestamp: new Date().toISOString(),
        route: route.path,
        x402_version: protocolVersion,
        network: settleRes.network,
        amount_atomic: route.amountAtomic,
        price_usd: route.priceUsd,
        payer: settleRes.payer || verifyRes.payer || null,
        status: "settled",
        transaction: settleRes.transaction,
        extension_responses: settleRes.extensionResponses ?? verifyRes.extensionResponses ?? null,
        latency_ms: Math.round(performance.now() - t0),
      },
      logPath
    );

    return c.json(resultPayload, 200);
  };
}
