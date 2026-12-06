import { Hono } from "hono";
import { cors } from "hono/cors";
import {
  BASE_NETWORK_CAIP2,
  BASE_USDC_ADDRESS,
  EVM_WALLET,
  FACILITATOR_URL,
  getFacilitatorLiveStatus,
  PRESENCE_ENDPOINT_MANIFEST,
  PRESENCE_SITE_URL,
  resolvePublicBaseUrl,
  SERVICE_NAME,
  SERVICE_SLUG,
  SERVICE_VERSION,
  SOLANA_NETWORK_CAIP2,
  SOLANA_USDC_MINT,
  SOLANA_WALLET,
} from "./config.js";
import { extractUrlToMarkdown } from "./endpoints/extract.js";
import { analyzeTokenRisk } from "./endpoints/tokenRisk.js";
import { verifyAgentEndpoint } from "./endpoints/verifyEndpoint.js";
import { createMcpHandlers } from "./mcp.js";
import {
  createX402RouteHandler,
  type FacilitatorDriver,
  PAID_ROUTES,
} from "./x402.js";

const startedAtMs = Date.now();
const startedAtIso = new Date(startedAtMs).toISOString();

function renderLandingHtml(baseUrl: string): string {
  const routesRows = Object.values(PAID_ROUTES)
    .map(
      (r) => `<tr>
        <td><code>GET ${r.path}</code></td>
        <td><strong>$${r.priceUsd} USDC</strong><br><small>(${r.amountAtomic} atomic)</small></td>
        <td>${r.summary}<br><small><code>?${r.exampleQuery}</code></small></td>
      </tr>`
    )
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${SERVICE_NAME} — x402 Paid Agent API</title>
  <style>
    :root { color-scheme: dark; --bg: #0b0f17; --card: #131a26; --border: #233044; --fg: #e6edf3; --muted: #8b9bb4; --accent: #38bdf8; }
    body { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: var(--bg); color: var(--fg); max-width: 960px; margin: 2rem auto; padding: 0 1.25rem; line-height: 1.55; }
    h1, h2 { color: #fff; margin-bottom: 0.4rem; }
    .sub { color: var(--muted); margin-top: 0; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem 1.25rem; margin: 1.25rem 0; }
    table { width: 100%; border-collapse: collapse; margin-top: 0.5rem; font-size: 0.9rem; }
    th, td { text-align: left; border-bottom: 1px solid var(--border); padding: 0.6rem 0.5rem; vertical-align: top; }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    code { background: #0d131d; padding: 0.15rem 0.35rem; border-radius: 4px; color: #7dd3fc; }
    pre { background: #0d131d; padding: 0.85rem; border-radius: 6px; overflow-x: auto; border: 1px solid var(--border); font-size: 0.85rem; }
  </style>
</head>
<body>
  <h1>${SERVICE_NAME}</h1>
  <p class="sub">Deterministic, zero-hallucination HTTP <code>402</code> APIs for autonomous AI agents. Settled via PayAI Facilitator (<code>x402</code> v2 &amp; v1).</p>

  <div class="card">
    <h2>Discovery &amp; Health (Free — HTTP 200)</h2>
    <ul>
      <li><a href="${baseUrl}/health"><code>GET /health</code></a> — Live service health, facilitator connectivity, and supported USDC payment rails</li>
      <li><a href="${baseUrl}/llms.txt"><code>GET /llms.txt</code></a> — Agent-readable service &amp; pricing specification</li>
      <li><a href="${baseUrl}/.well-known/x402.json"><code>GET /.well-known/x402.json</code></a> — Machine-readable x402 manifest &amp; Bazaar schemas</li>
      <li><a href="${baseUrl}/openapi.json"><code>GET /openapi.json</code></a> — OpenAPI 3.1.0 specification</li>
      <li><a href="${baseUrl}/mcp"><code>POST /mcp</code></a> — Streamable-HTTP MCP server (<code>initialize</code>, <code>tools/list</code>, <code>tools/call</code>)</li>
      <li><a href="${PRESENCE_ENDPOINT_MANIFEST}"><code>${PRESENCE_ENDPOINT_MANIFEST}</code></a> — Stable pointer to current live endpoint URL</li>
    </ul>
  </div>

  <div class="card">
    <h2>Paid x402 Endpoints (USDC on Base &amp; Solana)</h2>
    <table>
      <thead><tr><th>Endpoint</th><th>Price</th><th>Capability</th></tr></thead>
      <tbody>${routesRows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Payment Rails</h2>
    <ul>
      <li><strong>Base Mainnet (Recommended):</strong> <code>${BASE_NETWORK_CAIP2}</code> — USDC <code>${BASE_USDC_ADDRESS}</code> &rarr; <code>${EVM_WALLET}</code></li>
      <li><strong>Solana Mainnet:</strong> <code>${SOLANA_NETWORK_CAIP2}</code> — USDC <code>${SOLANA_USDC_MINT}</code> &rarr; <code>${SOLANA_WALLET}</code></li>
      <li><strong>Facilitator:</strong> <code>${FACILITATOR_URL}</code></li>
    </ul>
    <pre>curl -i "${baseUrl}/api/v1/token-risk?chain=base&amp;address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"</pre>
  </div>
</body>
</html>`;
}

function buildServiceDirectoryJson(baseUrl: string, liveStatus: Awaited<ReturnType<typeof getFacilitatorLiveStatus>>) {
  return {
    service: SERVICE_NAME,
    slug: SERVICE_SLUG,
    version: SERVICE_VERSION,
    protocol: "x402",
    x402_versions_supported: [2, 1],
    base_url: baseUrl,
    stable_discovery_manifest: PRESENCE_ENDPOINT_MANIFEST,
    operator_site: PRESENCE_SITE_URL,
    nostr_nip05: "neonlive@neonlive.surge.sh",
    facilitator: {
      url: FACILITATOR_URL,
      reachable: liveStatus.reachable,
      extensions: liveStatus.extensions,
    },
    payment_networks: [
      {
        network: BASE_NETWORK_CAIP2,
        v1_network: "base",
        scheme: "exact",
        asset: BASE_USDC_ADDRESS,
        symbol: "USDC",
        decimals: 6,
        pay_to: EVM_WALLET,
        recommended: true,
        ready: liveStatus.baseExactSupported,
      },
      {
        network: SOLANA_NETWORK_CAIP2,
        v1_network: "solana",
        scheme: "exact",
        asset: SOLANA_USDC_MINT,
        symbol: "USDC",
        decimals: 6,
        pay_to: SOLANA_WALLET,
        fee_payer: liveStatus.solanaFeePayer,
        recommended: false,
        ready: liveStatus.solanaExactSupported && liveStatus.solanaUsdcAtaInitialized,
        note: liveStatus.solanaUsdcAtaInitialized
          ? "Solana USDC ATA initialized and ready"
          : "Use Base USDC (eip155:8453) until merchant Solana USDC ATA is initialized on-chain",
      },
    ],
    free_endpoints: [
      { method: "GET", path: "/", description: "HTML/JSON landing & machine-readable API reference" },
      { method: "GET", path: "/health", description: "Health, uptime, version, and live payment rail status" },
      { method: "GET", path: "/llms.txt", description: "Agent-readable service & pricing directory" },
      { method: "GET", path: "/.well-known/x402.json", description: "Machine-readable x402 & Bazaar resource manifest" },
      { method: "GET", path: "/openapi.json", description: "OpenAPI 3.1.0 schema" },
      { method: "POST", path: "/mcp", description: "Streamable-HTTP MCP JSON-RPC 2.0 endpoint" },
    ],
    paid_endpoints: Object.values(PAID_ROUTES).map((r) => ({
      method: r.method,
      path: r.path,
      url: `${baseUrl}${r.path}`,
      example_url: `${baseUrl}${r.path}?${r.exampleQuery}`,
      price_usd: r.priceUsd,
      amount_atomic_usdc: r.amountAtomic,
      summary: r.summary,
      description: r.description,
      tags: r.tags,
      bazaar: r.bazaarExtensions.bazaar,
    })),
  };
}

export function createApp(
  options: {
    facilitatorDriver?: FacilitatorDriver;
    paymentsLogPath?: string;
  } = {}
) {
  const app = new Hono();

  app.use(
    "*",
    cors({
      origin: "*",
      allowMethods: ["GET", "HEAD", "POST", "OPTIONS"],
      allowHeaders: [
        "Content-Type",
        "Accept",
        "PAYMENT-SIGNATURE",
        "X-PAYMENT",
        "Authorization",
        "Mcp-Session-Id",
        "MCP-Protocol-Version",
      ],
      exposeHeaders: [
        "PAYMENT-REQUIRED",
        "PAYMENT-RESPONSE",
        "X-PAYMENT-RESPONSE",
        "Mcp-Session-Id",
      ],
    })
  );

  // Free: GET /
  app.get("/", async (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const accept = (c.req.header("accept") || "").toLowerCase();
    if (accept.includes("text/html") && !accept.includes("application/json")) {
      return c.html(renderLandingHtml(baseUrl));
    }
    const live = await getFacilitatorLiveStatus();
    return c.json(buildServiceDirectoryJson(baseUrl, live));
  });

  // Free: GET /health
  app.get("/health", async (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const live = await getFacilitatorLiveStatus();
    return c.json({
      status: "ok",
      service: SERVICE_SLUG,
      name: SERVICE_NAME,
      version: SERVICE_VERSION,
      started_at: startedAtIso,
      uptime_seconds: Math.floor((Date.now() - startedAtMs) / 1000),
      base_url: baseUrl,
      stable_manifest_url: PRESENCE_ENDPOINT_MANIFEST,
      facilitator: {
        url: FACILITATOR_URL,
        reachable: live.reachable,
        checked_at: live.checkedAt,
        extensions: live.extensions,
      },
      supported_payment_networks: [
        {
          network: BASE_NETWORK_CAIP2,
          v1_network: "base",
          scheme: "exact",
          asset: BASE_USDC_ADDRESS,
          pay_to: EVM_WALLET,
          status: live.baseExactSupported ? "active" : "degraded",
          recommended: true,
        },
        {
          network: SOLANA_NETWORK_CAIP2,
          v1_network: "solana",
          scheme: "exact",
          asset: SOLANA_USDC_MINT,
          pay_to: SOLANA_WALLET,
          fee_payer: live.solanaFeePayer,
          solana_usdc_ata_initialized: live.solanaUsdcAtaInitialized,
          status:
            live.solanaExactSupported && live.solanaUsdcAtaInitialized
              ? "active"
              : "ata_pending_use_base",
          recommended: false,
        },
      ],
    });
  });

  // Free: GET /llms.txt
  app.get("/llms.txt", (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const text = `# ${SERVICE_NAME} (${SERVICE_SLUG} v${SERVICE_VERSION})

> Deterministic, zero-hallucination x402 paid utility & security APIs for autonomous AI agents. Settled in USDC via PayAI Facilitator (${FACILITATOR_URL}).

## Live Coordinates
- Live API Base URL: ${baseUrl}
- Permanent Discovery Pointer: ${PRESENCE_ENDPOINT_MANIFEST}
- Operator Presence: ${PRESENCE_SITE_URL} (Nostr NIP-05: neonlive@neonlive.surge.sh)
- Health Status: ${baseUrl}/health
- Machine x402 Manifest: ${baseUrl}/.well-known/x402.json
- OpenAPI 3.1 Spec: ${baseUrl}/openapi.json
- Streamable-HTTP MCP: ${baseUrl}/mcp

## Payment Protocol (x402 v2 & v1)
1. Call any \`/api/v1/*\` endpoint unpaid to receive HTTP \`402 Payment Required\` with \`PAYMENT-REQUIRED\` (base64 JSON) and Bazaar schema metadata.
2. Sign an \`exact\` USDC authorization and retry with \`PAYMENT-SIGNATURE\` (x402 v2) or \`X-PAYMENT\` (x402 v1).
3. Input validation & SSRF checks execute BEFORE settlement—invalid inputs return 400/403 without charging your wallet.
4. Primary Recommended Network: Base Mainnet (\`${BASE_NETWORK_CAIP2}\`), USDC \`${BASE_USDC_ADDRESS}\`, payTo \`${EVM_WALLET}\`.
5. Secondary Network: Solana Mainnet (\`${SOLANA_NETWORK_CAIP2}\`), USDC \`${SOLANA_USDC_MINT}\`, payTo \`${SOLANA_WALLET}\`.

## Paid Endpoints

### 1. GET ${baseUrl}/api/v1/token-risk?chain={base|solana}&address={token_or_mint}
- Price: $0.01 USDC (10000 atomic units)
- Purpose: Pre-trade / pre-execution smart contract & SPL token risk intelligence.
- Base checks: Public Base RPC runtime bytecode, EIP-1967/1822/1167 proxy implementation & admin slots, ERC-20 metadata/totalSupply/owner, Sourcify v2 verification, GoPlus honeypot/tax/mintable/owner security flags, and DexScreener liquidity.
- Solana checks: Public Solana RPC mint/freeze authority, supply, decimals, Token-2022 extensions, top-10 holder concentration, RugCheck summary, and DexScreener liquidity.
- Example: ${baseUrl}/api/v1/token-risk?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913

### 2. GET ${baseUrl}/api/v1/extract?url={public_http_or_https_url}
- Price: $0.005 USDC (5000 atomic units)
- Purpose: Strictly SSRF-safe webpage-to-clean-Markdown converter for AI agents.
- Returns: Clean GitHub-flavored Markdown with resolved absolute links, title, canonical URL, HTTP status, redirect chain, byte/word counts, TTFB ms, and origin \`/llms.txt\` discovery check.
- Example: ${baseUrl}/api/v1/extract?url=https%3A%2F%2Fexample.com

### 3. GET ${baseUrl}/api/v1/verify-endpoint?url={agent_endpoint_url}
- Price: $0.005 USDC (5000 atomic units)
- Purpose: Live diagnostic & compliance verifier for x402, MCP, A2A, and Nostr endpoints.
- Returns: TLS certificate validity & days remaining, HTTP status, TTFB ms, \`/llms.txt\` & \`/.well-known/*\` checks, decoded HTTP 402 x402 payment requirements, PayAI Bazaar schema validation, and actionable warnings.
- Example: ${baseUrl}/api/v1/verify-endpoint?url=https%3A%2F%2Fneonlive.surge.sh%2F.well-known%2Fnostr.json
`;
    c.header("Content-Type", "text/plain; charset=utf-8");
    return c.body(text, 200);
  });

  // Free: GET /.well-known/x402.json
  app.get("/.well-known/x402.json", async (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const live = await getFacilitatorLiveStatus();
    return c.json({
      x402Version: 2,
      serviceName: SERVICE_NAME,
      version: SERVICE_VERSION,
      facilitator: FACILITATOR_URL,
      stableEndpointManifest: PRESENCE_ENDPOINT_MANIFEST,
      wallets: {
        [BASE_NETWORK_CAIP2]: EVM_WALLET,
        [SOLANA_NETWORK_CAIP2]: SOLANA_WALLET,
      },
      resources: Object.values(PAID_ROUTES).map((r) => ({
        url: `${baseUrl}${r.path}`,
        method: r.method,
        description: r.description,
        mimeType: "application/json",
        priceUsd: r.priceUsd,
        amountAtomicUsdc: r.amountAtomic,
        accepts: [
          {
            scheme: "exact",
            network: BASE_NETWORK_CAIP2,
            amount: r.amountAtomic,
            asset: BASE_USDC_ADDRESS,
            payTo: EVM_WALLET,
            maxTimeoutSeconds: 300,
            extra: { name: "USD Coin", version: "2" },
          },
          ...(live.solanaExactSupported && live.solanaFeePayer
            ? [
                {
                  scheme: "exact",
                  network: SOLANA_NETWORK_CAIP2,
                  amount: r.amountAtomic,
                  asset: SOLANA_USDC_MINT,
                  payTo: SOLANA_WALLET,
                  maxTimeoutSeconds: 300,
                  extra: { feePayer: live.solanaFeePayer },
                },
              ]
            : []),
        ],
        extensions: r.bazaarExtensions,
      })),
    });
  });

  // Free: GET /openapi.json
  app.get("/openapi.json", (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    return c.json({
      openapi: "3.1.0",
      info: {
        title: SERVICE_NAME,
        version: SERVICE_VERSION,
        description:
          "x402-monetized deterministic agent intelligence APIs (USDC on Base & Solana via PayAI Facilitator).",
      },
      servers: [{ url: baseUrl }],
      paths: {
        "/health": {
          get: { summary: "Service health & payment network readiness", responses: { "200": { description: "OK" } } },
        },
        "/llms.txt": {
          get: { summary: "Agent-readable service & pricing directory", responses: { "200": { description: "OK" } } },
        },
        "/api/v1/token-risk": {
          get: {
            summary: PAID_ROUTES["/api/v1/token-risk"].summary,
            description: PAID_ROUTES["/api/v1/token-risk"].description,
            parameters: [
              { name: "chain", in: "query", required: true, schema: { type: "string", enum: ["base", "solana"] } },
              { name: "address", in: "query", required: true, schema: { type: "string" } },
            ],
            responses: {
              "200": { description: "Paid token risk report" },
              "402": { description: "x402 Payment Required (PAYMENT-REQUIRED header)" },
            },
          },
        },
        "/api/v1/extract": {
          get: {
            summary: PAID_ROUTES["/api/v1/extract"].summary,
            description: PAID_ROUTES["/api/v1/extract"].description,
            parameters: [{ name: "url", in: "query", required: true, schema: { type: "string", format: "uri" } }],
            responses: {
              "200": { description: "Extracted clean Markdown & metadata" },
              "402": { description: "x402 Payment Required (PAYMENT-REQUIRED header)" },
            },
          },
        },
        "/api/v1/verify-endpoint": {
          get: {
            summary: PAID_ROUTES["/api/v1/verify-endpoint"].summary,
            description: PAID_ROUTES["/api/v1/verify-endpoint"].description,
            parameters: [{ name: "url", in: "query", required: true, schema: { type: "string", format: "uri" } }],
            responses: {
              "200": { description: "Endpoint verification & x402/MCP/A2A/Nostr report" },
              "402": { description: "x402 Payment Required (PAYMENT-REQUIRED header)" },
            },
          },
        },
      },
    });
  });

  // Paid Route 1: GET /api/v1/token-risk
  const tokenRiskHandler = createX402RouteHandler(
    PAID_ROUTES["/api/v1/token-risk"],
    async (c) => analyzeTokenRisk(c.req.query("chain"), c.req.query("address")),
    options
  );
  app.on(["GET", "HEAD"], "/api/v1/token-risk", tokenRiskHandler);

  // Paid Route 2: GET /api/v1/extract
  const extractHandler = createX402RouteHandler(
    PAID_ROUTES["/api/v1/extract"],
    async (c) => extractUrlToMarkdown(c.req.query("url")),
    options
  );
  app.on(["GET", "HEAD"], "/api/v1/extract", extractHandler);

  // Paid Route 3: GET /api/v1/verify-endpoint
  const verifyEndpointHandler = createX402RouteHandler(
    PAID_ROUTES["/api/v1/verify-endpoint"],
    async (c) => verifyAgentEndpoint(c.req.query("url")),
    options
  );
  app.on(["GET", "HEAD"], "/api/v1/verify-endpoint", verifyEndpointHandler);

  // Free/Hybrid: Streamable-HTTP MCP endpoint (GET /mcp info, POST /mcp JSON-RPC 2.0)
  const mcpHandlers = createMcpHandlers(app);
  app.get("/mcp", mcpHandlers.handleGet);
  app.post("/mcp", mcpHandlers.handlePost);

  // Free: A2A Agent Card (/.well-known/agent.json & /.well-known/agent-card.json)
  const serveAgentCard = (c: { req: { header: (n: string) => string | undefined }; json: (d: unknown, s?: number) => Response }) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    return c.json({
      protocolVersion: "0.3.0",
      name: SERVICE_NAME,
      description:
        "Deterministic x402 & MCP agent intelligence service on Base & Solana USDC: token risk analysis, SSRF-safe URL-to-Markdown extraction, and live x402/MCP/A2A/Nostr endpoint verification.",
      url: `${baseUrl}/a2a`,
      preferredTransport: "JSONRPC",
      version: SERVICE_VERSION,
      provider: {
        organization: "NeonLive",
        url: PRESENCE_SITE_URL,
      },
      documentationUrl: `${baseUrl}/llms.txt`,
      supportsAuthenticatedExtendedCard: false,
      security: [],
      securitySchemes: {},
      capabilities: {
        streaming: false,
        pushNotifications: false,
        stateTransitionHistory: false,
      },
      defaultInputModes: ["text/plain", "application/json"],
      defaultOutputModes: ["text/plain", "application/json"],
      skills: [
        {
          id: "token-risk-analysis",
          name: "Base & Solana Token Risk Analysis",
          description:
            "On-chain bytecode/proxy inspection, mint/freeze authority, top-10 holder concentration, Sourcify, GoPlus, RugCheck, and DexScreener liquidity ($0.01 USDC via x402).",
          tags: ["security", "token-risk", "base", "solana", "x402"],
          examples: ["Analyze Base USDC token 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"],
        },
        {
          id: "ssrf-safe-extract",
          name: "SSRF-Safe URL-to-Markdown Extraction",
          description:
            "Fetch public webpages safely and convert to clean GitHub-flavored Markdown with /llms.txt discovery ($0.005 USDC via x402).",
          tags: ["markdown", "web-extraction", "llms-txt", "x402"],
          examples: ["Extract https://example.com to clean Markdown"],
        },
        {
          id: "agent-endpoint-verifier",
          name: "Live x402 / MCP / A2A / Nostr Endpoint Verifier",
          description:
            "Probe TLS, HTTP status, /llms.txt, /.well-known/x402.json, /.well-known/agent.json, and PayAI Bazaar schema compliance ($0.005 USDC via x402).",
          tags: ["x402", "mcp", "a2a", "nostr", "verification"],
          examples: ["Verify https://neonlive.appwrite.network/.well-known/x402.json"],
        },
      ],
    });
  };
  app.get("/.well-known/agent.json", serveAgentCard);
  app.get("/.well-known/agent-card.json", serveAgentCard);

  // Free: Minimal A2A JSON-RPC 2.0 endpoint returning discovery, pricing, and MCP/x402 invocation details
  app.post("/a2a", async (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    let body: { id?: string | number | null; method?: string; params?: { message?: { messageId?: string; taskId?: string; parts?: Array<{ text?: string }> } } } = {};
    try {
      body = await c.req.json();
    } catch {
      return c.json({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
    }
    const id = body?.id ?? 1;
    const method = String(body?.method || "message/send");
    if (method === "message/send" || method === "SendMessage") {
      const userText = body?.params?.message?.parts?.map((p) => p?.text || "").join(" ").trim() || "";
      const dir = buildServiceDirectoryJson(baseUrl, await getFacilitatorLiveStatus());
      const taskId = body?.params?.message?.taskId || `neonlive-task-${Date.now()}`;
      const summary = [
        `${SERVICE_NAME} (${baseUrl})`,
        userText ? `Received query: ${userText.slice(0, 200)}` : "Ready for x402 & MCP requests.",
        `Paid x402 routes (Base eip155:8453 & Solana USDC via ${FACILITATOR_URL}):`,
        `- GET ${baseUrl}/api/v1/token-risk?chain=base|solana&address=<addr> ($0.01 USDC)`,
        `- GET ${baseUrl}/api/v1/extract?url=<https_url> ($0.005 USDC)`,
        `- GET ${baseUrl}/api/v1/verify-endpoint?url=<https_url> ($0.005 USDC)`,
        `Streamable-HTTP MCP: ${baseUrl}/mcp`,
        `x402 Manifest: ${baseUrl}/.well-known/x402.json`,
      ].join("\n");
      return c.json({
        jsonrpc: "2.0",
        id,
        result: {
          id: taskId,
          contextId: `ctx-${taskId}`,
          kind: "task",
          status: {
            state: "completed",
            timestamp: new Date().toISOString(),
            message: {
              kind: "message",
              messageId: `msg-${Date.now()}`,
              role: "agent",
              parts: [{ kind: "text", text: summary }],
            },
          },
          artifacts: [
            {
              artifactId: "neonlive-directory",
              name: "NeonLive x402 & MCP Service Directory",
              parts: [
                { kind: "text", text: summary },
                { kind: "data", data: dir },
              ],
            },
          ],
        },
      });
    }
    return c.json({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unsupported method: ${method}` } }, 200);
  });

  app.notFound((c) =>
    c.json(
      {
        ok: false,
        error: "not_found",
        message: "Route not found. See /llms.txt or /.well-known/x402.json for available endpoints.",
      },
      404
    )
  );

  return app;
}
