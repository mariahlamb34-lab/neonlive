import type { Context, Hono } from "hono";
import { resolvePublicBaseUrl, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import { PAID_ROUTES } from "./x402.js";

const SUPPORTED_PROTOCOL_VERSION = "2025-03-26";

export const MCP_TOOLS = [
  {
    name: "get_x402_catalog",
    description:
      "Return the live NeonLive Agent Intelligence x402 API catalog, endpoint pricing in USDC (Base & Solana), payment wallets, and PayAI facilitator details.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "get_service_health",
    description:
      "Check live NeonLive service uptime, PayAI facilitator reachability, and Base/Solana USDC payment rail readiness.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "quote_x402_call",
    description:
      "Get the canonical x402 v2 PAYMENT-REQUIRED challenge, atomic USDC amount, and PayAI Bazaar schema for one of NeonLive's paid endpoints without triggering settlement.",
    inputSchema: {
      type: "object",
      properties: {
        endpoint: {
          type: "string",
          enum: ["/api/v1/token-risk", "/api/v1/extract", "/api/v1/verify-endpoint"],
          description: "Target x402 endpoint path",
        },
        chain: {
          type: "string",
          enum: ["base", "solana"],
          description: "For /api/v1/token-risk: target chain",
        },
        address: {
          type: "string",
          description: "For /api/v1/token-risk: 0x Base address or Solana mint",
        },
        url: {
          type: "string",
          description: "For /api/v1/extract or /api/v1/verify-endpoint: public http(s) URL",
        },
      },
      required: ["endpoint"],
      additionalProperties: false,
    },
  },
  {
    name: "call_x402_endpoint",
    description:
      "Invoke a paid NeonLive x402 endpoint (/api/v1/token-risk, /api/v1/extract, or /api/v1/verify-endpoint). Omit payment_signature to receive the HTTP 402 PAYMENT-REQUIRED challenge; supply a signed base64 PAYMENT-SIGNATURE (x402 v2) or X-PAYMENT (x402 v1) payload to verify, execute (with pre-settle SSRF/input validation), and settle via PayAI.",
    inputSchema: {
      type: "object",
      properties: {
        endpoint: {
          type: "string",
          enum: ["/api/v1/token-risk", "/api/v1/extract", "/api/v1/verify-endpoint"],
          description: "Target paid x402 endpoint path",
        },
        chain: {
          type: "string",
          enum: ["base", "solana"],
          description: "For /api/v1/token-risk: target chain",
        },
        address: {
          type: "string",
          description: "For /api/v1/token-risk: 0x Base address or Solana mint",
        },
        url: {
          type: "string",
          description: "For /api/v1/extract or /api/v1/verify-endpoint: public http(s) URL",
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
];

function buildPaidEndpointUrl(
  baseUrl: string,
  args: Record<string, unknown>
): { url: string; endpoint: string } | { error: string } {
  const endpoint = typeof args.endpoint === "string" ? args.endpoint : "";
  if (!Object.prototype.hasOwnProperty.call(PAID_ROUTES, endpoint)) {
    return {
      error: `Unsupported endpoint '${endpoint}'. Expected one of: ${Object.keys(PAID_ROUTES).join(", ")}`,
    };
  }
  const u = new URL(`${baseUrl}${endpoint}`);
  if (endpoint === "/api/v1/token-risk") {
    if (typeof args.chain === "string" && args.chain) u.searchParams.set("chain", args.chain);
    if (typeof args.address === "string" && args.address) u.searchParams.set("address", args.address);
  } else {
    if (typeof args.url === "string" && args.url) u.searchParams.set("url", args.url);
  }
  return { url: u.toString(), endpoint };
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

    // Notifications (no id) -> 202 Accepted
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
            "NeonLive Agent Intelligence MCP server. Use get_x402_catalog or quote_x402_call for free x402 pricing & requirements, or call_x402_endpoint with an x402 PAYMENT-SIGNATURE to run paid Base/Solana token risk analysis, SSRF-safe URL extraction, or endpoint diagnostics.",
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

      if (toolName === "quote_x402_call") {
        const built = buildPaidEndpointUrl(baseUrl, args);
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
            headers: { Host: hostHeader, Accept: "application/json" },
          })
        );
        const challenge = await res.json();
        const resultObj = {
          status: res.status,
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
        const built = buildPaidEndpointUrl(baseUrl, args);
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
        if (typeof args.payment_signature === "string" && args.payment_signature.trim()) {
          if (args.x402_version === 1) {
            headers["X-PAYMENT"] = args.payment_signature.trim();
          } else {
            headers["PAYMENT-SIGNATURE"] = args.payment_signature.trim();
          }
        }
        const res = await app.request(new Request(built.url, { headers }));
        const data = await res.json();
        const resultObj = {
          status: res.status,
          request_url: built.url,
          payment_required_header: res.headers.get("payment-required"),
          payment_response_header:
            res.headers.get("payment-response") || res.headers.get("x-payment-response"),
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

      return c.json(jsonRpcError(id, -32602, `Unknown tool: ${toolName}`));
    }

    return c.json(jsonRpcError(id, -32601, `Method not found: ${method}`));
  };

  return { handleGet, handlePost };
}
