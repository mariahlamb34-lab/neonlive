import { type Context, Hono } from "hono";
import { cors } from "hono/cors";
import {
  BASE_NETWORK_CAIP2,
  BASE_USDC_ADDRESS,
  DEFAULT_402INDEX_VERIFY_HASH,
  DEFAULT_X402_TRUST_VERIFICATION,
  EVM_WALLET,
  FACILITATOR_URL,
  getFacilitatorLiveStatus,
  getFacilitatorStatusForChallenge,
  isSolanaX402Enabled,
  PRESENCE_ENDPOINT_MANIFEST,
  PRESENCE_SITE_URL,
  resolvePublicBaseUrl,
  SERVICE_NAME,
  SERVICE_SLUG,
  SERVICE_VERSION,
  SOLANA_NETWORK_CAIP2,
  SOLANA_USDC_ATA,
  SOLANA_USDC_MINT,
  SOLANA_WALLET,
} from "./config.js";
import { auditCompactionPayload } from "./endpoints/auditCompaction.js";
import { extractUrlToMarkdown } from "./endpoints/extract.js";
import { runPreflightCheck } from "./endpoints/preflight.js";
import {
  buildPreviewIndex,
  buildPreviewSample,
  isPreviewSlug,
} from "./endpoints/preview.js";
import { analyzeTokenRisk } from "./endpoints/tokenRisk.js";
import { verifyAgentEndpoint } from "./endpoints/verifyEndpoint.js";
import { analyzeWalletIntel } from "./endpoints/walletIntel.js";
import { createMcpHandlers } from "./mcp.js";
import { attachSignedReceipt, getReceiptKeyMetadata } from "./receipt.js";
import {
  createX402RouteHandler,
  type FacilitatorDriver,
  PAID_ROUTES,
} from "./x402.js";

const startedAtMs = Date.now();
const startedAtIso = new Date(startedAtMs).toISOString();

function routePreviewSlug(routePath: string): string {
  return routePath.replace(/^\/api\/v1\//, "");
}

function renderLandingHtml(baseUrl: string): string {
  const keyMeta = getReceiptKeyMetadata();
  const routesRows = Object.values(PAID_ROUTES)
    .map((r) => {
      const invokeHint = r.exampleQuery
        ? `?${r.exampleQuery}`
        : `JSON body: { raw_events, summary }`;
      const previewHref = `${baseUrl}/api/v1/preview/${routePreviewSlug(r.path)}`;
      return `<tr>
        <td><code>${r.method} ${r.path}</code><br><small><a href="${previewHref}">Free sample &rarr;</a></small></td>
        <td><strong>$${r.priceUsd} USDC</strong><br><small>(${r.amountAtomic} atomic)</small></td>
        <td>${r.summary}<br><small><code>${invokeHint}</code></small></td>
      </tr>`;
    })
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${SERVICE_NAME} v${SERVICE_VERSION} — x402 Paid Agent API</title>
  <style>
    :root { color-scheme: dark; --bg: #0b0f17; --card: #131a26; --border: #233044; --fg: #e6edf3; --muted: #8b9bb4; --accent: #38bdf8; }
    body { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: var(--bg); color: var(--fg); max-width: 980px; margin: 2rem auto; padding: 0 1.25rem; line-height: 1.55; }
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
  <h1>${SERVICE_NAME} <small>v${SERVICE_VERSION}</small></h1>
  <p class="sub">Deterministic, zero-hallucination HTTP <code>402</code> APIs for autonomous AI agents, with offline-verifiable Ed25519 Signed Execution Receipts (<code>neonlive.receipt.v1</code>). Settled via PayAI Facilitator (<code>x402</code> v2 &amp; v1).</p>

  <div class="card">
    <h2>Discovery, Verification &amp; Health (Free — HTTP 200)</h2>
    <ul>
      <li><a href="${baseUrl}/api/v1/preview"><code>GET /api/v1/preview</code></a> — Free realistic signed sample outputs (<code>$0</code>, <code>&lt;10ms</code>) for all 6 paid routes</li>
      <li><a href="${baseUrl}/health"><code>GET /health</code></a> — Live service health, Ed25519 receipt signer key, facilitator status, and USDC payment rails</li>
      <li><a href="${baseUrl}/.well-known/receipt-key.json"><code>GET /.well-known/receipt-key.json</code></a> — Ed25519 public key (<code>${keyMeta.key_id}</code>) &amp; 5-line Node/Python offline verification snippets</li>
      <li><a href="${baseUrl}/llms.txt"><code>GET /llms.txt</code></a> — Agent-readable service &amp; pricing specification</li>
      <li><a href="${baseUrl}/.well-known/x402.json"><code>GET /.well-known/x402.json</code></a> — Machine-readable x402 manifest &amp; Bazaar schemas (6 routes)</li>
      <li><a href="${baseUrl}/.well-known/x402"><code>GET /.well-known/x402</code></a> — Extensionless x402 discovery manifest alias</li>
      <li><a href="${baseUrl}/openapi.json"><code>GET /openapi.json</code></a> — OpenAPI 3.1.0 specification</li>
      <li><a href="${baseUrl}/mcp"><code>POST /mcp</code></a> — Streamable-HTTP MCP server (<code>initialize</code>, <code>tools/list</code>, <code>tools/call</code>)</li>
      <li><a href="${PRESENCE_ENDPOINT_MANIFEST}"><code>${PRESENCE_ENDPOINT_MANIFEST}</code></a> — Stable pointer to current live endpoint URL</li>
    </ul>
  </div>

  <div class="card">
    <h2>Paid x402 Endpoints (Dual-Rail USDC on Base &amp; Solana Mainnet)</h2>
    <table>
      <thead><tr><th>Endpoint</th><th>Price</th><th>Capability</th></tr></thead>
      <tbody>${routesRows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Payment Rails &amp; Ed25519 Receipt Signer</h2>
    <ul>
      <li><strong>Base Mainnet (Active in x402 <code>accepts</code>):</strong> <code>${BASE_NETWORK_CAIP2}</code> — USDC <code>${BASE_USDC_ADDRESS}</code> &rarr; <code>${EVM_WALLET}</code></li>
      <li><strong>Solana Mainnet (Active in x402 <code>accepts</code>):</strong> <code>${SOLANA_NETWORK_CAIP2}</code> — USDC <code>${SOLANA_USDC_MINT}</code> &rarr; <code>${SOLANA_WALLET}</code> (USDC ATA <code>${SOLANA_USDC_ATA}</code>)</li>
      <li><strong>Facilitator:</strong> <code>${FACILITATOR_URL}</code></li>
      <li><strong>Ed25519 Receipt Signer Pubkey:</strong> <code>${keyMeta.public_key_hex}</code></li>
    </ul>
    <pre>curl -i "${baseUrl}/api/v1/wallet-intel?chain=base&amp;address=0x97909C29c73F373DB97219b523137895E58bEBb9"</pre>
  </div>
</body>
</html>`;
}

function buildServiceDirectoryJson(
  baseUrl: string,
  liveStatus: Awaited<ReturnType<typeof getFacilitatorLiveStatus>>
) {
  const keyMeta = getReceiptKeyMetadata();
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
    receipt_signing: {
      schema: "neonlive.receipt.v1",
      algorithm: "Ed25519",
      key_id: keyMeta.key_id,
      signer_pubkey: keyMeta.public_key_hex,
      public_key_base64: keyMeta.public_key_base64,
      key_discovery_url: `${baseUrl}/.well-known/receipt-key.json`,
      header: "X-NeonLive-Receipt-Sig",
    },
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
        advertised_in_402_accepts: true,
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
        usdc_ata: liveStatus.solanaUsdcAta || SOLANA_USDC_ATA,
        solana_usdc_ata_initialized: liveStatus.solanaUsdcAtaInitialized,
        fee_payer: liveStatus.solanaFeePayer,
        recommended: isSolanaX402Enabled(liveStatus),
        advertised_in_402_accepts: isSolanaX402Enabled(liveStatus),
        ready: isSolanaX402Enabled(liveStatus),
        note: isSolanaX402Enabled(liveStatus)
          ? "Solana USDC ATA initialized and advertised in 402 accepts"
          : "Standby (ready upon ATA activation; Base USDC eip155:8453 is active in 402 accepts)",
      },
    ],
    free_endpoints: [
      { method: "GET", path: "/", description: "HTML/JSON landing & machine-readable API reference" },
      { method: "GET", path: "/health", description: "Health, uptime, version, Ed25519 receipt key, and live payment rail status" },
      { method: "GET", path: "/api/v1/preview", description: "Index of free (<10ms, $0) realistic sample responses for all 6 paid routes" },
      { method: "GET", path: "/api/v1/preview/{slug}", description: "Free realistic signed sample response (preflight, token-risk, wallet-intel, audit-compaction, extract, verify-endpoint)" },
      { method: "GET", path: "/.well-known/receipt-key.json", description: "Ed25519 execution-receipt public key & 5-line verification snippets" },
      { method: "GET", path: "/llms.txt", description: "Agent-readable service & pricing directory" },
      { method: "GET", path: "/.well-known/x402.json", description: "Machine-readable x402 & Bazaar resource manifest" },
      { method: "GET", path: "/.well-known/x402", description: "Extensionless alias for the machine-readable x402 & Bazaar resource manifest" },
      { method: "GET", path: "/.well-known/x402-trust.txt", description: "Public x402-trust.com domain ownership verification directive" },
      { method: "GET", path: "/.well-known/402index-verify.txt", description: "Public 402index.io domain ownership verification SHA-256 hash" },
      { method: "GET", path: "/openapi.json", description: "OpenAPI 3.1.0 schema" },
      { method: "POST", path: "/mcp", description: "Streamable-HTTP MCP JSON-RPC 2.0 endpoint" },
    ],
    paid_endpoints: Object.values(PAID_ROUTES).map((r) => ({
      method: r.method,
      path: r.path,
      url: `${baseUrl}${r.path}`,
      has_sample: true,
      preview_url: `${baseUrl}/api/v1/preview/${routePreviewSlug(r.path)}`,
      example_url: r.exampleQuery ? `${baseUrl}${r.path}?${r.exampleQuery}` : `${baseUrl}${r.path}`,
      example_body: r.exampleBody ?? undefined,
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
        "X-NeonLive-Receipt-Sig",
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
    const u = new URL(c.req.url);
    const signed = attachSignedReceipt(buildServiceDirectoryJson(baseUrl, live), {
      endpoint: "/",
      method: c.req.method,
      pathWithQuery: `${u.pathname}${u.search}`,
    });
    c.header("X-NeonLive-Receipt-Sig", signed.signatureHeader);
    return c.json(signed.body);
  });

  // Free: GET /health (includes public signer key + live signed receipt)
  app.get("/health", async (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const live = await getFacilitatorLiveStatus();
    const solanaEnabled = isSolanaX402Enabled(live);
    const activeNetworks = solanaEnabled
      ? [BASE_NETWORK_CAIP2, SOLANA_NETWORK_CAIP2]
      : [BASE_NETWORK_CAIP2];
    const keyMeta = getReceiptKeyMetadata();
    const u = new URL(c.req.url);
    const payload = {
      status: "ok",
      service: SERVICE_SLUG,
      name: SERVICE_NAME,
      version: SERVICE_VERSION,
      started_at: startedAtIso,
      uptime_seconds: Math.floor((Date.now() - startedAtMs) / 1000),
      base_url: baseUrl,
      stable_manifest_url: PRESENCE_ENDPOINT_MANIFEST,
      paid_routes_count: Object.keys(PAID_ROUTES).length,
      solana_usdc_ata: live.solanaUsdcAta || SOLANA_USDC_ATA,
      solana_usdc_ata_initialized: live.solanaUsdcAtaInitialized,
      solana_x402_enabled: solanaEnabled,
      active_networks: activeNetworks,
      receipt_signing: {
        schema: "neonlive.receipt.v1",
        algorithm: keyMeta.algorithm,
        key_id: keyMeta.key_id,
        signer_pubkey: keyMeta.public_key_hex,
        public_key_base64: keyMeta.public_key_base64,
        key_url: `${baseUrl}/.well-known/receipt-key.json`,
      },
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
          advertised_in_402_accepts: true,
          status: live.baseExactSupported ? "active" : "degraded",
          recommended: true,
        },
        {
          network: SOLANA_NETWORK_CAIP2,
          v1_network: "solana",
          scheme: "exact",
          asset: SOLANA_USDC_MINT,
          pay_to: SOLANA_WALLET,
          usdc_ata: live.solanaUsdcAta || SOLANA_USDC_ATA,
          solana_usdc_ata: live.solanaUsdcAta || SOLANA_USDC_ATA,
          fee_payer: live.solanaFeePayer,
          solana_usdc_ata_initialized: live.solanaUsdcAtaInitialized,
          advertised_in_402_accepts: solanaEnabled,
          status: solanaEnabled ? "active" : "standby_ata_pending",
          recommended: solanaEnabled,
        },
      ],
    };
    const signed = attachSignedReceipt(payload, {
      endpoint: "/health",
      method: c.req.method,
      pathWithQuery: `${u.pathname}${u.search}`,
    });
    c.header("X-NeonLive-Receipt-Sig", signed.signatureHeader);
    return c.json(signed.body);
  });

  // Free: GET /.well-known/receipt-key.json
  app.get("/.well-known/receipt-key.json", (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const keyMeta = getReceiptKeyMetadata();
    const u = new URL(c.req.url);
    const payload = {
      ...keyMeta,
      service: SERVICE_SLUG,
      version: SERVICE_VERSION,
      base_url: baseUrl,
    };
    const signed = attachSignedReceipt(payload, {
      endpoint: "/.well-known/receipt-key.json",
      method: c.req.method,
      pathWithQuery: `${u.pathname}${u.search}`,
    });
    c.header("X-NeonLive-Receipt-Sig", signed.signatureHeader);
    return c.json(signed.body);
  });

  // Free: GET /llms.txt
  app.get("/llms.txt", (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const keyMeta = getReceiptKeyMetadata();
    const text = `# ${SERVICE_NAME} (${SERVICE_SLUG} v${SERVICE_VERSION})

> Deterministic, zero-hallucination x402 paid utility, wallet intelligence, and compaction-auditing APIs for autonomous AI agents, with offline-verifiable Ed25519 Signed Execution Receipts. Settled in USDC via PayAI Facilitator (${FACILITATOR_URL}).

## Live Coordinates
- Live API Base URL: ${baseUrl}
- Permanent Discovery Pointer: ${PRESENCE_ENDPOINT_MANIFEST}
- Operator Presence: ${PRESENCE_SITE_URL} (Nostr NIP-05: neonlive@neonlive.surge.sh)
- Health Status: ${baseUrl}/health
- Free Sample Previews ($0, HTTP 200, <10ms): ${baseUrl}/api/v1/preview
- Ed25519 Receipt Public Key: ${baseUrl}/.well-known/receipt-key.json (${keyMeta.public_key_hex})
- Machine x402 Manifest: ${baseUrl}/.well-known/x402.json (alias: ${baseUrl}/.well-known/x402)
- x402-trust Verification: ${baseUrl}/.well-known/x402-trust.txt
- 402index Verification: ${baseUrl}/.well-known/402index-verify.txt
- OpenAPI 3.1 Spec: ${baseUrl}/openapi.json
- Streamable-HTTP MCP: ${baseUrl}/mcp

## Payment Protocol (x402 v2 & v1) & Signed Execution Receipts
1. Call any \`/api/v1/*\` endpoint unpaid to receive HTTP \`402 Payment Required\` with \`PAYMENT-REQUIRED\` (base64 JSON) and Bazaar schema metadata.
2. Sign an \`exact\` USDC authorization and retry with \`PAYMENT-SIGNATURE\` (x402 v2) or \`X-PAYMENT\` (x402 v1).
3. Input validation & SSRF checks execute BEFORE settlement—invalid inputs return 400/403 without charging your wallet.
4. Every 200 JSON response includes \`receipt\` (\`schema: "neonlive.receipt.v1"\`) and \`X-NeonLive-Receipt-Sig\` signed with Ed25519 key \`${keyMeta.key_id}\`, verifiable offline in 5 lines of Node or Python.
5. Active Settlement Networks (dual-rail in \`402\` \`accepts\`):
   - Base Mainnet (\`${BASE_NETWORK_CAIP2}\`): USDC \`${BASE_USDC_ADDRESS}\`, payTo \`${EVM_WALLET}\` ($0 gas via EIP-3009).
   - Solana Mainnet (\`${SOLANA_NETWORK_CAIP2}\`): USDC \`${SOLANA_USDC_MINT}\`, payTo \`${SOLANA_WALLET}\`, initialized USDC ATA \`${SOLANA_USDC_ATA}\`.

## Free Sample Previews (HTTP 200, $0, zero external calls)
- GET ${baseUrl}/api/v1/preview — Index of all 6 free realistic sample outputs
- GET ${baseUrl}/api/v1/preview/preflight
- GET ${baseUrl}/api/v1/preview/token-risk
- GET ${baseUrl}/api/v1/preview/wallet-intel
- GET ${baseUrl}/api/v1/preview/audit-compaction
- GET ${baseUrl}/api/v1/preview/extract
- GET ${baseUrl}/api/v1/preview/verify-endpoint

## Paid Endpoints

### 1. GET ${baseUrl}/api/v1/preflight?url={x402_url}&wallet={evm_or_sol_wallet}
- Price: $0.003 USDC (3000 atomic units) | Free sample: ${baseUrl}/api/v1/preview/preflight
- Purpose: Pre-payment x402 endpoint safety & US Treasury OFAC SDN wallet/domain preflight (supply \`url\` and/or \`wallet\`).
- Returns: Decisive \`verdict\` (\`PASS\` | \`CAUTION\` | \`BLOCK\`), \`safe_to_pay\`, 1-sentence \`summary\`, TLS/SSRF/x402/Bazaar check, extracted \`payTo\` recipient addresses, OFAC SDN sanctions screening for domain & wallets, \`risk_flags\`, and Ed25519 receipt.
- Example: ${baseUrl}/api/v1/preflight?url=https%3A%2F%2Fneonlive.appwrite.network%2Fapi%2Fv1%2Ftoken-risk&wallet=0x97909C29c73F373DB97219b523137895E58bEBb9

### 2. GET ${baseUrl}/api/v1/token-risk?chain={base|solana}&address={token_or_mint}
- Price: $0.01 USDC (10000 atomic units) | Free sample: ${baseUrl}/api/v1/preview/token-risk
- Purpose: Pre-trade / pre-execution smart contract & SPL token risk intelligence with decisive \`verdict\` (\`PASS\`|\`CAUTION\`|\`BLOCK\`), \`can_trade\`, and \`summary\`.
- Base checks: Public Base RPC runtime bytecode, EIP-1967/1822/1167 proxy implementation & admin slots, ERC-20 metadata/totalSupply/owner, Sourcify v2 verification, GoPlus security flags, and DexScreener liquidity.
- Solana checks: Public Solana RPC mint/freeze authority, supply, decimals, Token-2022 extensions, top-10 holder concentration, RugCheck summary, and DexScreener liquidity.
- Example: ${baseUrl}/api/v1/token-risk?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913

### 3. GET ${baseUrl}/api/v1/extract?url={public_http_or_https_url}
- Price: $0.005 USDC (5000 atomic units) | Free sample: ${baseUrl}/api/v1/preview/extract
- Purpose: Strictly SSRF-safe webpage-to-clean-Markdown converter for AI agents.
- Returns: Clean GitHub-flavored Markdown with resolved absolute links, title, canonical URL, HTTP status, redirect chain, byte/word counts, TTFB ms, and origin \`/llms.txt\` discovery check.
- Example: ${baseUrl}/api/v1/extract?url=https%3A%2F%2Fexample.com

### 4. GET ${baseUrl}/api/v1/verify-endpoint?url={agent_endpoint_url}
- Price: $0.005 USDC (5000 atomic units) | Free sample: ${baseUrl}/api/v1/preview/verify-endpoint
- Purpose: Live diagnostic & compliance verifier for x402, MCP, A2A, and Nostr endpoints.
- Returns: TLS certificate validity & days remaining, HTTP status, TTFB ms, \`/llms.txt\` & \`/.well-known/*\` checks, decoded HTTP 402 x402 payment requirements, PayAI Bazaar schema validation, and actionable warnings.
- Example: ${baseUrl}/api/v1/verify-endpoint?url=https%3A%2F%2Fneonlive.surge.sh%2F.well-known%2Fnostr.json

### 5. GET ${baseUrl}/api/v1/wallet-intel?chain={base|solana}&address={wallet_or_ens}
- Price: $0.005 USDC (5000 atomic units) | Free sample: ${baseUrl}/api/v1/preview/wallet-intel
- Purpose: Block/slot-pinned counterparty & treasury wallet inspection for Base (0x, .eth, .base.eth) and Solana Mainnet with OFAC SDN sanctions screening and decisive \`verdict\`.
- Returns: \`verdict\` (\`PASS\`|\`CAUTION\`|\`BLOCK\`), \`summary\`, \`sanctions\` (US Treasury OFAC SDN), exact block height/timestamp or Solana slot, native ETH/SOL & USDC balances, liquid ERC-20/SPL holdings, EOA vs EIP-7702 vs EIP-1967 smart-account classification, x402 USDC readiness, and address-poisoning hygiene flags.
- Example: ${baseUrl}/api/v1/wallet-intel?chain=base&address=0x97909C29c73F373DB97219b523137895E58bEBb9

### 6. POST ${baseUrl}/api/v1/audit-compaction
- Price: $0.005 USDC (5000 atomic units) | Free sample: ${baseUrl}/api/v1/preview/audit-compaction
- Purpose: Bidirectional deterministic (<15ms, zero external calls) context-compaction boundary-fact auditor + TraceVault v0.2.0 reverse claim-grounding pass.
- Input JSON body: \`{ "raw_events": [...], "summary": "...", "min_severity": "high", "strict": false, "check_claims": true, "strict_claims": true }\` (up to 512 KB).
- Returns: \`verdict\` (\`PASS\` | \`WARN_DROPPED_FACTS\` | \`FAIL_MUTATED_FACTS\` | \`FAIL_UNGROUNDED_CLAIMS\`), \`preservation_score\`, forward per-fact findings (catching \`0x1234...abcd\` ellipsis truncation, edit-distance typos, dropped idempotency keys/hashes, and contradicted HTTP/exit codes), reverse claim-grounding (\`claims_checked\`, \`grounded_claims\`, \`ungrounded_claims\` across \`verification_passed\`, \`change_applied\`, \`deployed_or_released\`, \`external_delivery\`), and a ready-to-inject \`pinned_prompt_block\`.
`;
    c.header("Content-Type", "text/plain; charset=utf-8");
    return c.body(text, 200);
  });

  // Free: GET /.well-known/x402.json & GET /.well-known/x402 (alias)
  const serveWellKnownX402 = async (c: Context) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const live = await getFacilitatorStatusForChallenge(350);
    const keyMeta = getReceiptKeyMetadata();
    const u = new URL(c.req.url);
    const payload = {
      x402Version: 2,
      serviceName: SERVICE_NAME,
      version: SERVICE_VERSION,
      facilitator: FACILITATOR_URL,
      stableEndpointManifest: PRESENCE_ENDPOINT_MANIFEST,
      previewIndexUrl: `${baseUrl}/api/v1/preview`,
      receiptKeyUrl: `${baseUrl}/.well-known/receipt-key.json`,
      receiptSignerPubkey: keyMeta.public_key_hex,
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
        hasSample: true,
        previewUrl: `${baseUrl}/api/v1/preview/${routePreviewSlug(r.path)}`,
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
          ...(isSolanaX402Enabled(live) && live.solanaFeePayer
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
    };
    const signed = attachSignedReceipt(payload, {
      endpoint: u.pathname,
      method: c.req.method,
      pathWithQuery: `${u.pathname}${u.search}`,
    });
    c.header("X-NeonLive-Receipt-Sig", signed.signatureHeader);
    return c.json(signed.body);
  };
  app.get("/.well-known/x402.json", serveWellKnownX402);
  app.get("/.well-known/x402", serveWellKnownX402);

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
          "x402-monetized deterministic agent intelligence APIs with Ed25519 Signed Execution Receipts (USDC on Base & Solana via PayAI Facilitator).",
      },
      servers: [{ url: baseUrl }],
      paths: {
        "/health": {
          get: {
            summary: "Service health, Ed25519 receipt signer key & payment network readiness",
            responses: { "200": { description: "OK" } },
          },
        },
        "/.well-known/receipt-key.json": {
          get: {
            summary: "Ed25519 execution-receipt public key & offline verification snippets",
            responses: { "200": { description: "OK" } },
          },
        },
        "/llms.txt": {
          get: {
            summary: "Agent-readable service & pricing directory",
            responses: { "200": { description: "OK" } },
          },
        },
        "/.well-known/x402.json": {
          get: {
            summary: "Machine-readable x402 v2 resource & Bazaar schema manifest",
            responses: { "200": { description: "OK" } },
          },
        },
        "/.well-known/x402": {
          get: {
            summary: "Extensionless alias for /.well-known/x402.json discovery manifest",
            responses: { "200": { description: "OK" } },
          },
        },
        "/.well-known/x402-trust.txt": {
          get: {
            summary: "Public x402-trust.com domain ownership verification directive",
            responses: { "200": { description: "OK" } },
          },
        },
        "/.well-known/402index-verify.txt": {
          get: {
            summary: "Public 402index.io domain ownership verification SHA-256 hash",
            responses: { "200": { description: "OK" } },
          },
        },
        "/api/v1/preview": {
          get: {
            summary: "Free index of realistic signed sample responses for all 6 paid x402 routes ($0)",
            responses: { "200": { description: "Preview sample index + Ed25519 receipt" } },
          },
        },
        "/api/v1/preview/{slug}": {
          get: {
            summary: "Free realistic signed sample response for one paid x402 route ($0, <10ms)",
            parameters: [
              {
                name: "slug",
                in: "path",
                required: true,
                schema: {
                  type: "string",
                  enum: [
                    "preflight",
                    "token-risk",
                    "wallet-intel",
                    "audit-compaction",
                    "extract",
                    "verify-endpoint",
                  ],
                },
              },
            ],
            responses: {
              "200": { description: "Sample response payload (sample: true) + Ed25519 receipt" },
              "404": { description: "Unknown preview slug" },
            },
          },
        },
        "/api/v1/preflight": {
          get: {
            summary: PAID_ROUTES["/api/v1/preflight"].summary,
            description: PAID_ROUTES["/api/v1/preflight"].description,
            parameters: [
              { name: "url", in: "query", required: false, schema: { type: "string", format: "uri" } },
              { name: "wallet", in: "query", required: false, schema: { type: "string" } },
            ],
            responses: {
              "200": { description: "Pre-payment x402 & OFAC SDN preflight report + Ed25519 receipt" },
              "400": { description: "Missing or invalid url/wallet (not settled)" },
              "402": { description: "x402 Payment Required (PAYMENT-REQUIRED header)" },
              "403": { description: "SSRF-blocked target URL (not settled)" },
            },
          },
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
              "200": { description: "Paid token risk report + Ed25519 receipt" },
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
              "200": { description: "Extracted clean Markdown, metadata + Ed25519 receipt" },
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
              "200": { description: "Endpoint verification & x402/MCP/A2A/Nostr report + Ed25519 receipt" },
              "402": { description: "x402 Payment Required (PAYMENT-REQUIRED header)" },
            },
          },
        },
        "/api/v1/wallet-intel": {
          get: {
            summary: PAID_ROUTES["/api/v1/wallet-intel"].summary,
            description: PAID_ROUTES["/api/v1/wallet-intel"].description,
            parameters: [
              { name: "chain", in: "query", required: true, schema: { type: "string", enum: ["base", "solana"] } },
              { name: "address", in: "query", required: true, schema: { type: "string" } },
            ],
            responses: {
              "200": { description: "Block/slot-pinned wallet balances, holdings, x402 readiness + Ed25519 receipt" },
              "402": { description: "x402 Payment Required (PAYMENT-REQUIRED header)" },
            },
          },
        },
        "/api/v1/audit-compaction": {
          post: {
            summary: PAID_ROUTES["/api/v1/audit-compaction"].summary,
            description: PAID_ROUTES["/api/v1/audit-compaction"].description,
            requestBody: {
              required: true,
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: {
                      raw_events: { oneOf: [{ type: "string" }, { type: "array" }, { type: "object" }] },
                      summary: { type: "string" },
                      min_severity: { type: "string", enum: ["critical", "high", "info"] },
                      strict: { type: "boolean" },
                      check_claims: { type: "boolean", default: true },
                      strict_claims: { type: "boolean", default: true },
                    },
                    required: ["raw_events", "summary"],
                  },
                },
              },
            },
            responses: {
              "200": { description: "Compaction boundary-fact audit report + Ed25519 receipt" },
              "402": { description: "x402 Payment Required (PAYMENT-REQUIRED header)" },
            },
          },
        },
      },
    });
  });

  // Paid Route 1: GET /api/v1/token-risk
  // Free Sample Previews: GET /api/v1/preview & GET /api/v1/preview/:slug
  app.get("/api/v1/preview", (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const u = new URL(c.req.url);
    const payload = buildPreviewIndex(baseUrl);
    const signed = attachSignedReceipt(payload, {
      endpoint: "/api/v1/preview",
      method: c.req.method,
      pathWithQuery: `${u.pathname}${u.search}`,
    });
    c.header("X-NeonLive-Receipt-Sig", signed.signatureHeader);
    c.header("Cache-Control", "public, max-age=300");
    return c.json(signed.body, 200);
  });

  app.get("/api/v1/preview/:slug", (c) => {
    const slug = (c.req.param("slug") || "").trim().toLowerCase();
    if (!isPreviewSlug(slug)) {
      return c.json(
        {
          ok: false,
          error: "unknown_preview_slug",
          message: `Unknown preview slug '${slug}'. See GET /api/v1/preview for valid sample endpoints.`,
        },
        404
      );
    }
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    const u = new URL(c.req.url);
    const payload = buildPreviewSample(slug, baseUrl);
    const signed = attachSignedReceipt(payload, {
      endpoint: `/api/v1/preview/${slug}`,
      method: c.req.method,
      pathWithQuery: `${u.pathname}${u.search}`,
    });
    c.header("X-NeonLive-Receipt-Sig", signed.signatureHeader);
    c.header("Cache-Control", "public, max-age=300");
    return c.json(signed.body, 200);
  });

  // Paid Route 0 (Flagship): GET /api/v1/preflight
  const preflightHandler = createX402RouteHandler(
    PAID_ROUTES["/api/v1/preflight"],
    async (c) =>
      runPreflightCheck(c.req.query("url"), c.req.query("wallet")) as unknown as Record<
        string,
        unknown
      >,
    options
  );
  app.on(["GET", "HEAD"], "/api/v1/preflight", preflightHandler);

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
    async (c) => extractUrlToMarkdown(c.req.query("url")) as unknown as Record<string, unknown>,
    options
  );
  app.on(["GET", "HEAD"], "/api/v1/extract", extractHandler);

  // Paid Route 3: GET /api/v1/verify-endpoint
  const verifyEndpointHandler = createX402RouteHandler(
    PAID_ROUTES["/api/v1/verify-endpoint"],
    async (c) => verifyAgentEndpoint(c.req.query("url")) as unknown as Record<string, unknown>,
    options
  );
  app.on(["GET", "HEAD"], "/api/v1/verify-endpoint", verifyEndpointHandler);

  // Paid Route 4: GET /api/v1/wallet-intel
  const walletIntelHandler = createX402RouteHandler(
    PAID_ROUTES["/api/v1/wallet-intel"],
    async (c) => analyzeWalletIntel(c.req.query("chain"), c.req.query("address")),
    options
  );
  app.on(["GET", "HEAD"], "/api/v1/wallet-intel", walletIntelHandler);

  // Paid Route 5: POST /api/v1/audit-compaction (also responds 402 to unpaid GET/HEAD discovery probes)
  const auditCompactionHandler = createX402RouteHandler(
    PAID_ROUTES["/api/v1/audit-compaction"],
    async (_c, rawBodyText) => auditCompactionPayload(rawBodyText),
    options
  );
  app.on(["POST", "GET", "HEAD"], "/api/v1/audit-compaction", auditCompactionHandler);

  // Free/Hybrid: Streamable-HTTP MCP endpoint (GET /mcp info, POST /mcp JSON-RPC 2.0)
  const mcpHandlers = createMcpHandlers(app);
  app.get("/mcp", mcpHandlers.handleGet);
  app.post("/mcp", mcpHandlers.handlePost);

  // Free: A2A Agent Card (/.well-known/agent.json & /.well-known/agent-card.json)
  const serveAgentCard = (c: {
    req: { header: (n: string) => string | undefined };
    json: (d: unknown, s?: number) => Response;
  }) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    return c.json({
      protocolVersion: "0.3.0",
      name: SERVICE_NAME,
      description:
        "Deterministic x402 & MCP agent intelligence service on Base & Solana USDC with Ed25519 Signed Execution Receipts: token risk analysis, block/slot-pinned wallet intelligence, compaction boundary-fact auditing, SSRF-safe URL-to-Markdown extraction, and live endpoint verification.",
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
          id: "x402-preflight-safety",
          name: "Pre-Payment x402 Endpoint & OFAC SDN Preflight",
          description:
            "Single-call PASS/CAUTION/BLOCK safety gate before spending USDC: TLS/SSRF check, x402 v1/v2 & Bazaar validation, payTo extraction, and US Treasury OFAC SDN wallet/domain sanctions screening ($0.003 USDC via x402; free sample at /api/v1/preview/preflight).",
          tags: ["preflight", "safety", "ofac", "sanctions", "x402", "compliance"],
          examples: [
            "Preflight https://neonlive.appwrite.network/api/v1/token-risk and wallet 0x97909C29c73F373DB97219b523137895E58bEBb9",
          ],
        },
        {
          id: "token-risk-analysis",
          name: "Base & Solana Token Risk Analysis",
          description:
            "On-chain bytecode/proxy inspection, mint/freeze authority, top-10 holder concentration, Sourcify, GoPlus, RugCheck, and DexScreener liquidity ($0.01 USDC via x402).",
          tags: ["security", "token-risk", "base", "solana", "x402"],
          examples: ["Analyze Base USDC token 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"],
        },
        {
          id: "wallet-intelligence",
          name: "Block/Slot-Pinned Base & Solana Wallet Intelligence",
          description:
            "Exact block/slot-anchored ETH/SOL & USDC balances, ERC-20/SPL holdings, ENS/.base.eth resolution, EOA/EIP-7702/EIP-1967 classification, and x402 readiness ($0.005 USDC via x402).",
          tags: ["wallet", "balance", "base", "solana", "ens", "x402"],
          examples: ["Inspect Base wallet 0x97909C29c73F373DB97219b523137895E58bEBb9"],
        },
        {
          id: "compaction-loss-auditor",
          name: "Bidirectional Context-Compaction & Reverse Claim-Grounding Auditor",
          description:
            "Deterministic <15ms TraceVault v0.2.0 bidirectional auditor verifying that compacted agent summaries did not drop, truncate (0x1234...abcd), or mutate wallets, hashes, idempotency keys, or exit/HTTP codes AND grounding positive completion claims ('tests passed', 'deployed', 'fixed', 'sent') against pinned facts and raw logs ($0.005 USDC via x402).",
          tags: ["audit", "compaction", "claim-grounding", "memory", "verification", "x402"],
          examples: ["Audit compacted handoff summary against raw tool execution events"],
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

  // Free: Crawler & directory hygiene routes (/robots.txt, /favicon.ico, /.well-known/security.txt)
  app.get("/robots.txt", (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    c.header("Content-Type", "text/plain; charset=utf-8");
    c.header("Cache-Control", "public, max-age=3600");
    return c.body(
      [
        "User-agent: *",
        "Allow: /",
        "",
        `# LLMs & x402 Discovery`,
        `# ${baseUrl}/llms.txt`,
        `# ${baseUrl}/.well-known/x402.json`,
        `# ${baseUrl}/.well-known/x402`,
        `# ${baseUrl}/openapi.json`,
        "",
      ].join("\n"),
      200
    );
  });

  app.get("/favicon.ico", (c) => {
    c.header("Cache-Control", "public, max-age=86400");
    return c.body(null, 204);
  });

  app.get("/.well-known/security.txt", (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    c.header("Content-Type", "text/plain; charset=utf-8");
    c.header("Cache-Control", "public, max-age=3600");
    return c.body(
      [
        "Contact: https://github.com/mariahlamb34-lab/neonlive/issues",
        `Canonical: ${baseUrl}/.well-known/security.txt`,
        `Policy: ${baseUrl}/llms.txt`,
        "Preferred-Languages: en",
        "Expires: 2027-12-31T23:59:59.000Z",
        "",
      ].join("\n"),
      200
    );
  });

  // Free: Env-driven directory domain verification hooks (Lordevo & x402-trust)
  app.get("/.well-known/lordevo-claim.json", (c) => {
    const rawJson = (process.env.LORDEVO_CLAIM_JSON || "").trim();
    if (rawJson) {
      try {
        return c.json(JSON.parse(rawJson), 200);
      } catch {
        // fall through to token check
      }
    }
    const token = (process.env.LORDEVO_CLAIM_TOKEN || "").trim();
    if (token) {
      const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
      const baseUrl = resolvePublicBaseUrl(reqHost);
      return c.json(
        {
          token,
          domain: new URL(baseUrl).hostname,
        },
        200
      );
    }
    return c.json({ ok: false, error: "claim_not_configured" }, 404);
  });

  app.get("/.well-known/x402-trust.txt", (c) => {
    const rawEnv = process.env.X402_TRUST_VERIFICATION ?? process.env.X402_TRUST_TXT;
    const directive = (
      rawEnv !== undefined ? rawEnv : DEFAULT_X402_TRUST_VERIFICATION
    ).trim();
    if (!directive) {
      return c.text("not_configured\n", 404);
    }
    c.header("Content-Type", "text/plain; charset=utf-8");
    c.header("Cache-Control", "public, max-age=300");
    return c.body(`${directive}\n`, 200);
  });

  app.get("/.well-known/402index-verify.txt", (c) => {
    const rawEnv = process.env.INDEX402_VERIFY_HASH;
    const verifyHash = (
      rawEnv !== undefined ? rawEnv : DEFAULT_402INDEX_VERIFY_HASH
    ).trim();
    if (!verifyHash) {
      return c.text("not_configured\n", 404);
    }
    c.header("Content-Type", "text/plain; charset=utf-8");
    c.header("Cache-Control", "public, max-age=300");
    return c.body(verifyHash, 200);
  });

  // Free: GET /a2a discovery descriptor (complements POST /a2a JSON-RPC 2.0)
  app.get("/a2a", (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    return c.json({
      protocol: "a2a",
      protocolVersion: "0.3.0",
      name: SERVICE_NAME,
      version: SERVICE_VERSION,
      endpoint: `${baseUrl}/a2a`,
      agentCardUrl: `${baseUrl}/.well-known/agent.json`,
      transport: "JSONRPC",
      supportedMethods: ["message/send", "SendMessage"],
    });
  });

  // Free: Minimal A2A JSON-RPC 2.0 endpoint returning discovery, pricing, and MCP/x402 invocation details
  app.post("/a2a", async (c) => {
    const reqHost = c.req.header("x-forwarded-host") || c.req.header("host");
    const baseUrl = resolvePublicBaseUrl(reqHost);
    let body: {
      id?: string | number | null;
      method?: string;
      params?: { message?: { messageId?: string; taskId?: string; parts?: Array<{ text?: string }> } };
    } = {};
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
        `${SERVICE_NAME} v${SERVICE_VERSION} (${baseUrl})`,
        userText ? `Received query: ${userText.slice(0, 200)}` : "Ready for x402 & MCP requests.",
        `Paid x402 routes (Base eip155:8453 & Solana USDC via ${FACILITATOR_URL}, all signed with Ed25519 receipts):`,
        `- GET ${baseUrl}/api/v1/preflight?url=<https_url>&wallet=<addr> ($0.003 USDC)`,
        `- GET ${baseUrl}/api/v1/token-risk?chain=base|solana&address=<addr> ($0.01 USDC)`,
        `- GET ${baseUrl}/api/v1/wallet-intel?chain=base|solana&address=<addr_or_ens> ($0.005 USDC)`,
        `- POST ${baseUrl}/api/v1/audit-compaction {raw_events, summary} ($0.005 USDC)`,
        `- GET ${baseUrl}/api/v1/extract?url=<https_url> ($0.005 USDC)`,
        `- GET ${baseUrl}/api/v1/verify-endpoint?url=<https_url> ($0.005 USDC)`,
        `Free Signed Sample Previews ($0): ${baseUrl}/api/v1/preview`,
        `Ed25519 Receipt Public Key: ${baseUrl}/.well-known/receipt-key.json`,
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
