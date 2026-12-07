import type { Context, Hono } from "hono";
import { resolvePublicBaseUrl, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import { getReceiptKeyMetadata, verifySignedResponsePayload } from "./receipt.js";
import { PAID_ROUTES } from "./x402.js";

const SUPPORTED_PROTOCOL_VERSION = "2025-03-26";

const ENDPOINT_ENUM = [
  "/api/v1/preflight",
  "/api/v1/token-risk",
  "/api/v1/extract",
  "/api/v1/verify-endpoint",
  "/api/v1/wallet-intel",
  "/api/v1/audit-compaction",
];

const PREVIEW_SLUG_ENUM = [
  "preflight",
  "token-risk",
  "wallet-intel",
  "audit-compaction",
  "extract",
  "verify-endpoint",
];

export const MCP_TOOLS = [
  {
    name: "get_x402_catalog",
    description:
      "Return the live NeonLive Agent Intelligence x402 API catalog (all 6 paid routes + free /api/v1/preview/* samples), endpoint pricing in USDC (Base & Solana), Ed25519 receipt signer public key, and PayAI facilitator details.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "get_service_health",
    description:
      "Check live NeonLive service uptime, Ed25519 receipt signer metadata, PayAI facilitator reachability, and Base/Solana USDC payment rail readiness.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "preview_x402_sample",
    description:
      "Fetch a free ($0, <10ms, zero upstream calls) realistic signed sample response from /api/v1/preview/{slug} so agents can inspect exact JSON schemas before paying.",
    inputSchema: {
      type: "object",
      properties: {
        slug: {
          type: "string",
          enum: PREVIEW_SLUG_ENUM,
          description:
            "Optional route slug ('preflight', 'token-risk', 'wallet-intel', 'audit-compaction', 'extract', or 'verify-endpoint'). Omit to return the preview index.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "quote_x402_call",
    description:
      "Get the canonical x402 v2 PAYMENT-REQUIRED challenge, atomic USDC amount, and PayAI Bazaar schema for any of NeonLive's 6 paid endpoints without triggering settlement.",
    inputSchema: {
      type: "object",
      properties: {
        endpoint: {
          type: "string",
          enum: ENDPOINT_ENUM,
          description: "Target x402 endpoint path",
        },
        chain: {
          type: "string",
          enum: ["base", "solana"],
          description: "For /api/v1/token-risk or /api/v1/wallet-intel: target chain",
        },
        address: {
          type: "string",
          description:
            "For /api/v1/token-risk or /api/v1/wallet-intel: 0x address, .eth/.base.eth name, or Solana pubkey",
        },
        url: {
          type: "string",
          description:
            "For /api/v1/preflight, /api/v1/extract, or /api/v1/verify-endpoint: public http(s) URL",
        },
        wallet: {
          type: "string",
          description:
            "For /api/v1/preflight: optional 0x EVM or base58 Solana wallet address for US Treasury OFAC SDN screening",
        },
      },
      required: ["endpoint"],
      additionalProperties: false,
    },
  },
  {
    name: "call_x402_endpoint",
    description:
      "Invoke any paid NeonLive x402 endpoint (/api/v1/preflight, /api/v1/token-risk, /api/v1/wallet-intel, /api/v1/audit-compaction, /api/v1/extract, or /api/v1/verify-endpoint). Omit payment_signature to receive the HTTP 402 PAYMENT-REQUIRED challenge; supply a signed base64 PAYMENT-SIGNATURE (x402 v2) or X-PAYMENT (x402 v1) payload to verify, execute (with pre-settle SSRF/input validation), settle via PayAI, and receive an Ed25519 signed execution receipt.",
    inputSchema: {
      type: "object",
      properties: {
        endpoint: {
          type: "string",
          enum: ENDPOINT_ENUM,
          description: "Target paid x402 endpoint path",
        },
        chain: {
          type: "string",
          enum: ["base", "solana"],
          description: "For /api/v1/token-risk or /api/v1/wallet-intel: target chain",
        },
        address: {
          type: "string",
          description:
            "For /api/v1/token-risk or /api/v1/wallet-intel: 0x address, .eth/.base.eth name, or Solana pubkey",
        },
        url: {
          type: "string",
          description:
            "For /api/v1/preflight, /api/v1/extract, or /api/v1/verify-endpoint: public http(s) URL",
        },
        wallet: {
          type: "string",
          description:
            "For /api/v1/preflight: optional 0x EVM or base58 Solana wallet address for US Treasury OFAC SDN screening",
        },
        raw_events: {
          description: "For /api/v1/audit-compaction: JSONL string or array of raw event objects/lines",
          oneOf: [{ type: "string" }, { type: "array" }, { type: "object" }],
        },
        summary: {
          type: "string",
          description: "For /api/v1/audit-compaction: compacted summary text to audit",
        },
        min_severity: {
          type: "string",
          enum: ["critical", "high", "info"],
          description: "For /api/v1/audit-compaction: minimum severity filter (default 'high')",
        },
        strict: {
          type: "boolean",
          description: "For /api/v1/audit-compaction: strict non-critical drop check",
        },
        check_claims: {
          type: "boolean",
          description:
            "For /api/v1/audit-compaction: enable TraceVault v0.2.0 reverse claim-grounding pass (default true)",
        },
        strict_claims: {
          type: "boolean",
          description:
            "For /api/v1/audit-compaction: fail verdict when ungrounded claims exist (default true)",
        },
        payment_signature: {
          type: "string",
          description: "Base64-encoded x402 v2 PAYMENT-SIGNATURE (or v1 X-PAYMENT) payload",
        },
        x402_version: {
          type: "integer",
          enum: [1, 2],
          description: "Optional x402 protocol version hint (default 2)",
        },
      },
      required: ["endpoint"],
      additionalProperties: false,
    },
  },
  {
    name: "verify_execution_receipt",
    description:
      "Verify a NeonLive Ed25519 Signed Execution Receipt (neonlive.receipt.v1) and canonical SHA-256 payload digest for free.",
    inputSchema: {
      type: "object",
      properties: {
        response_json: {
          type: "object",
          description: "Complete JSON response object containing top-level 'receipt'",
        },
      },
      required: ["response_json"],
      additionalProperties: false,
    },
  },
];

function buildPaidEndpointRequestSpec(
  baseUrl: string,
  args: Record<string, unknown>
):
  | { url: string; endpoint: string; method: "GET" | "POST"; jsonBody?: string }
  | { error: string } {
  const endpoint = typeof args.endpoint === "string" ? args.endpoint : "";
  if (!Object.prototype.hasOwnProperty.call(PAID_ROUTES, endpoint)) {
    return {
      error: `Unsupported endpoint '${endpoint}'. Expected one of: ${Object.keys(PAID_ROUTES).join(", ")}`,
    };
  }
  const route = PAID_ROUTES[endpoint];
  const u = new URL(`${baseUrl}${endpoint}`);

  if (endpoint === "/api/v1/token-risk" || endpoint === "/api/v1/wallet-intel") {
    if (typeof args.chain === "string" && args.chain) u.searchParams.set("chain", args.chain);
    if (typeof args.address === "string" && args.address) u.searchParams.set("address", args.address);
    return { url: u.toString(), endpoint, method: "GET" };
  }

  if (endpoint === "/api/v1/preflight") {
    if (typeof args.url === "string" && args.url) u.searchParams.set("url", args.url);
    if (typeof args.wallet === "string" && args.wallet) u.searchParams.set("wallet", args.wallet);
    return { url: u.toString(), endpoint, method: "GET" };
  }

  if (endpoint === "/api/v1/audit-compaction") {
    const bodyObj: Record<string, unknown> = {};
    if (args.raw_events !== undefined) bodyObj.raw_events = args.raw_events;
    if (args.summary !== undefined) bodyObj.summary = args.summary;
    if (args.min_severity !== undefined) bodyObj.min_severity = args.min_severity;
    if (args.strict !== undefined) bodyObj.strict = args.strict;
    if (args.check_claims !== undefined) bodyObj.check_claims = args.check_claims;
    if (args.strict_claims !== undefined) bodyObj.strict_claims = args.strict_claims;
    return {
      url: u.toString(),
      endpoint,
      method: "POST",
      jsonBody: Object.keys(bodyObj).length > 0 ? JSON.stringify(bodyObj) : undefined,
    };
  }

  if (typeof args.url === "string" && args.url) u.searchParams.set("url", args.url);
  return { url: u.toString(), endpoint, method: route.method };
}

function jsonRpcResult(id: string | number | null, result: unknown) {
  return { jsonrpc: "2.0", id, result };
}

function jsonRpcError(
  id: string | number | null,
  code: number,
  message: string,
  data?: unknown
) {
  return {
    jsonrpc: "2.0",
    id,
    error: data !== undefined ? { code, message, data } : { code, message },
  };
}

export function createMcpHandlers(app: Hono) {
  const handleGet = (c: Context) => {
    const accept = (c.req.header("accept") || "").toLowerCase();
    if (accept.includes("text/event-stream") && !accept.includes("application/json")) {
      c.header("Allow", "POST, OPTIONS");
      return c.json(
        {
          ok: false,
          error: "method_not_allowed",
          message: "Use POST /mcp for Streamable HTTP MCP JSON-RPC requests.",
        },
        405
      );
    }
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const keyMeta = getReceiptKeyMetadata();
    return c.json({
      protocol: "mcp",
      transport: "streamable-http",
      protocolVersion: SUPPORTED_PROTOCOL_VERSION,
      endpoint: `${baseUrl}/mcp`,
      serverInfo: {
        name: "neonlive-agent-intelligence",
        title: SERVICE_NAME,
        version: SERVICE_VERSION,
      },
      receiptSigning: {
        schema: "neonlive.receipt.v1",
        keyId: keyMeta.key_id,
        publicKeyHex: keyMeta.public_key_hex,
        keyUrl: `${baseUrl}/.well-known/receipt-key.json`,
      },
      tools: MCP_TOOLS.map((t) => ({ name: t.name, description: t.description })),
    });
  };

  const handlePost = async (c: Context) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const hostHeader = reqHost || new URL(baseUrl).host;

    let payload: unknown;
    try {
      payload = await c.req.json();
    } catch {
      return c.json(jsonRpcError(null, -32700, "Parse error: invalid JSON"), 400);
    }

    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      return c.json(
        jsonRpcError(null, -32600, "Invalid Request: expected JSON-RPC 2.0 object"),
        400
      );
    }

    const msg = payload as {
      jsonrpc?: unknown;
      id?: string | number | null;
      method?: unknown;
      params?: Record<string, unknown>;
    };

    if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return c.json(
        jsonRpcError(msg.id ?? null, -32600, "Invalid Request: jsonrpc='2.0' and method required"),
        400
      );
    }

    if (msg.id === undefined) {
      return c.body(null, 202);
    }

    const id = msg.id;
    const method = msg.method;
    const params = msg.params && typeof msg.params === "object" ? msg.params : {};

    if (method === "initialize") {
      const clientVersion =
        typeof params.protocolVersion === "string" && params.protocolVersion
          ? params.protocolVersion
          : SUPPORTED_PROTOCOL_VERSION;
      const negotiated =
        clientVersion === "2024-11-05" || clientVersion === "2025-03-26" || clientVersion === "2025-06-18"
          ? clientVersion
          : SUPPORTED_PROTOCOL_VERSION;
      return c.json(
        jsonRpcResult(id, {
          protocolVersion: negotiated,
          capabilities: {
            tools: { listChanged: false },
          },
          serverInfo: {
            name: "neonlive-agent-intelligence",
            title: SERVICE_NAME,
            version: SERVICE_VERSION,
          },
          instructions:
            `NeonLive Agent Intelligence MCP server (v${SERVICE_VERSION}). Use get_x402_catalog, preview_x402_sample, or quote_x402_call for free x402 pricing, realistic sample payloads & schemas; call_x402_endpoint with an x402 PAYMENT-SIGNATURE (dual-rail Base USDC eip155:8453 + Solana USDC solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp active) to run pre-payment x402 & OFAC SDN preflight ($0.003), token risk, wallet intelligence, bidirectional compaction & reverse claim-grounding auditing, SSRF-safe extraction, or endpoint diagnostics; and verify_execution_receipt to cryptographically verify Ed25519 receipts.`,
        })
      );
    }

    if (method === "ping") {
      return c.json(jsonRpcResult(id, {}));
    }

    if (method === "tools/list") {
      return c.json(jsonRpcResult(id, { tools: MCP_TOOLS }));
    }

    if (method === "tools/call") {
      const toolName = typeof params.name === "string" ? params.name : "";
      const args =
        params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
          ? (params.arguments as Record<string, unknown>)
          : {};

      if (toolName === "get_x402_catalog") {
        const res = await app.request(
          new Request(`${baseUrl}/`, {
            headers: { Host: hostHeader, Accept: "application/json" },
          })
        );
        const data = await res.json();
        return c.json(
          jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
            structuredContent: data,
          })
        );
      }

      if (toolName === "get_service_health") {
        const res = await app.request(
          new Request(`${baseUrl}/health`, {
            headers: { Host: hostHeader, Accept: "application/json" },
          })
        );
        const data = await res.json();
        return c.json(
          jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
            structuredContent: data,
          })
        );
      }

      if (toolName === "preview_x402_sample") {
        const slug = typeof args.slug === "string" && args.slug.trim() ? args.slug.trim() : "";
        const previewPath = slug ? `/api/v1/preview/${encodeURIComponent(slug)}` : "/api/v1/preview";
        const res = await app.request(
          new Request(`${baseUrl}${previewPath}`, {
            headers: { Host: hostHeader, Accept: "application/json" },
          })
        );
        const data = await res.json();
        return c.json(
          jsonRpcResult(id, {
            isError: res.status >= 400,
            content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
            structuredContent: data,
          })
        );
      }

      if (toolName === "quote_x402_call") {
        const built = buildPaidEndpointRequestSpec(baseUrl, args);
        if ("error" in built) {
          return c.json(
            jsonRpcResult(id, {
              isError: true,
              content: [{ type: "text", text: built.error }],
            })
          );
        }
        const res = await app.request(
          new Request(built.url, {
            method: built.method,
            headers: { Host: hostHeader, Accept: "application/json" },
          })
        );
        const challenge = await res.json();
        const resultObj = {
          status: res.status,
          method: built.method,
          request_url: built.url,
          payment_required_header: res.headers.get("payment-required"),
          challenge,
        };
        return c.json(
          jsonRpcResult(id, {
            content: [{ type: "text", text: JSON.stringify(resultObj, null, 2) }],
            structuredContent: resultObj,
          })
        );
      }

      if (toolName === "call_x402_endpoint") {
        const built = buildPaidEndpointRequestSpec(baseUrl, args);
        if ("error" in built) {
          return c.json(
            jsonRpcResult(id, {
              isError: true,
              content: [{ type: "text", text: built.error }],
            })
          );
        }
        const headers: Record<string, string> = {
          Host: hostHeader,
          Accept: "application/json",
        };
        if (built.method === "POST") {
          headers["Content-Type"] = "application/json";
        }
        if (typeof args.payment_signature === "string" && args.payment_signature.trim()) {
          if (args.x402_version === 1) {
            headers["X-PAYMENT"] = args.payment_signature.trim();
          } else {
            headers["PAYMENT-SIGNATURE"] = args.payment_signature.trim();
          }
        }
        const res = await app.request(
          new Request(built.url, {
            method: built.method,
            headers,
            body: built.method === "POST" ? built.jsonBody ?? "" : undefined,
          })
        );
        const data = await res.json();
        const resultObj = {
          status: res.status,
          method: built.method,
          request_url: built.url,
          payment_required_header: res.headers.get("payment-required"),
          payment_response_header:
            res.headers.get("payment-response") || res.headers.get("x-payment-response"),
          receipt_signature_header: res.headers.get("x-neonlive-receipt-sig"),
          data,
        };
        return c.json(
          jsonRpcResult(id, {
            isError: res.status >= 500 || res.status === 400 || res.status === 403,
            content: [{ type: "text", text: JSON.stringify(resultObj, null, 2) }],
            structuredContent: resultObj,
          })
        );
      }

      if (toolName === "verify_execution_receipt") {
        const respObj =
          args.response_json && typeof args.response_json === "object" && !Array.isArray(args.response_json)
            ? (args.response_json as Record<string, unknown>)
            : null;
        if (!respObj) {
          return c.json(
            jsonRpcResult(id, {
              isError: true,
              content: [{ type: "text", text: "Argument 'response_json' must be a JSON object" }],
            })
          );
        }
        const keyMeta = getReceiptKeyMetadata();
        const check = verifySignedResponsePayload(respObj, keyMeta.public_key_hex);
        return c.json(
          jsonRpcResult(id, {
            isError: !check.valid,
            content: [{ type: "text", text: JSON.stringify(check, null, 2) }],
            structuredContent: check,
          })
        );
      }

      return c.json(jsonRpcError(id, -32602, `Unknown tool: ${toolName}`));
    }

    return c.json(jsonRpcError(id, -32601, `Method not found: ${method}`));
  };

  return { handleGet, handlePost };
}
