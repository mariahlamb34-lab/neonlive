# NeonLive x402 Paid Agent Intelligence API — Operational Runbook

## 1. Overview & Live Discovery Coordinates

- **Service Directory:** `/home/octopus/workspace/services/neonlive-x402`
- **Local Bind:** `http://127.0.0.1:8402` (`neonlive-x402.service`)
- **Public HTTPS Tunnel:** Tracked dynamically in `/home/octopus/workspace/services/neonlive-x402/runtime-state.json` (`neonlive-x402-tunnel.service`)
- **Permanent Public Discovery Manifest:** `https://neonlive.surge.sh/api-endpoint.json` (auto-updated under `flock /tmp/neonlive_surge.lock` whenever the Cloudflare tunnel starts or rotates)
- **Facilitator:** `https://facilitator.payai.network` (`@x402/core@2.33.0`, `@x402/extensions@2.33.0`, `@payai/facilitator`)
- **Sanitized Payment Audit Log:** `/home/octopus/workspace/services/neonlive-x402/payments.jsonl`

## 2. Self-Custody Receiving Wallets

| Network (x402 v2 CAIP-2 / v1) | Asset (USDC) | Receiving Wallet (`payTo`) | Operational Status |
|---|---|---|---|
| `eip155:8453` / `base` | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `0x97909C29c73F373DB97219b523137895E58bEBb9` | **Active (`accepts[0]`)** — `$0.00` seller gas via EIP-3009 `transferWithAuthorization` |
| `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` / `solana` | `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` | `JiqN3jgac6Ks2FBikd6Zk2svgBfQ9xFzrx7m2oduQBq` | **Listed (`accepts[1]`)** — PayAI `feePayer` (`CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww`) configured; initialize recipient USDC ATA (~`0.00204 SOL` rent) before accepting Solana settlements |

## 3. Endpoints & Pricing

### Free Discovery & Health Endpoints (`HTTP 200`)
- `GET /` — HTML human landing page or machine-readable JSON reference (`Accept: application/json`)
- `GET /health` — Live service status, uptime, tunnel base URL, facilitator reachability, and network readiness
- `GET /llms.txt` — Agent-readable service & pricing directory
- `GET /.well-known/x402.json` — Complete x402 v2 resource & Bazaar schema manifest
- `GET /openapi.json` — OpenAPI 3.1.0 specification

### Paid x402 Endpoints (`HTTP 402` unpaid -> `/verify` -> execute -> `/settle` -> `HTTP 200`)
1. `GET /api/v1/token-risk?chain=base|solana&address=<addr>` — **`$0.01 USDC` (`10000` atomic)**
   - **Base:** Live JSON-RPC bytecode size, EIP-1967/1822/1167 proxy slots, ERC-20 `name`/`symbol`/`decimals`/`totalSupply`/`owner`, Sourcify v2 verification, GoPlus token security flags, and DexScreener liquidity.
   - **Solana:** Live JSON-RPC SPL Token / Token-2022 mint & freeze authorities, supply, decimals, extension inspection, top-10 holder concentration (`getTokenLargestAccounts` with RugCheck full-report fallback), RugCheck risk summary, and DexScreener liquidity.
2. `GET /api/v1/extract?url=<https_url>` — **`$0.005 USDC` (`5000` atomic)**
   - Strictly SSRF-safe URL-to-GitHub-Flavored-Markdown extractor returning title, canonical URL, HTTP status, validated redirect chain, byte/word counts, origin `/llms.txt` check, and clean Markdown.
3. `GET /api/v1/verify-endpoint?url=<https_url>` — **`$0.005 USDC` (`5000` atomic)**
   - Strictly SSRF-safe live diagnostic probe for AI-agent endpoints (`x402`, `MCP`, `A2A`, `Nostr NIP-05/NIP-11`), reporting TLS certificate validity & days remaining, TTFB ms, discovery file checks, parsed `402` x402 v1/v2 payment requirements, PayAI Bazaar schema validation, and actionable warnings.

## 4. Security & Host Networking Notes

- **DNS-over-HTTPS (DoH) SSRF Protection (`src/ssrf.ts`):** This WSL2 host routes standard UDP/TCP port 53 DNS through a local TUN Fake-IP resolver (`198.18.0.0/15`), which would mask DNS-rebinding domains like `127.0.0.1.nip.io`. `src/ssrf.ts` resolves target hostnames directly against authoritative HTTPS DoH (`dns.google` + `cloudflare-dns.com`) and validates every hop of HTTP `30x` redirects against loopback, RFC1918, link-local (`169.254.0.0/16`), benchmark (`198.18.0.0/15`), CGNAT, multicast, and IPv6 private ranges.
- **Buyer-Safe Settlement Order (`src/x402.ts`):** Paid requests run `POST /verify` first, then execute the endpoint handler, and only call `POST /settle` if execution succeeds (`200`). Invalid parameters (`400`), SSRF blocks (`403`), or upstream errors (`502`) return `payment_settled: false` without charging the buyer.
- **Proxy Requirement:** Outbound Node.js `fetch` requires `/etc/environment` (`HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:7890`) plus `NODE_USE_ENV_PROXY=1`. Both `systemd` units configure this automatically.
- **Surge Site Coordination:** `scripts/run-tunnel-and-sync.sh` acquires `flock -w 90 /tmp/neonlive_surge.lock`, verifies `.well-known/nostr.json`, `index.html`, `llms.txt`, and `atlas/` exist, writes **only** `/home/octopus/workspace/presence/site/api-endpoint.json`, and publishes via `SURGE_TOKEN` from `/home/octopus/workspace/.identities/surge.json` without printing credentials.

## 5. Operations & Verification Commands

### Service Lifecycle (`systemd`)
```bash
# Check status of API server and Cloudflare tunnel
systemctl status neonlive-x402.service neonlive-x402-tunnel.service --no-pager

# Tail live tunnel & Surge sync logs
sudo journalctl -u neonlive-x402-tunnel.service -f

# Rebuild & restart API server after code edits
set -a && source /etc/environment && set +a
export NODE_USE_ENV_PROXY=1 PATH="/home/octopus/.local/node24/bin:$PATH"
cd /home/octopus/workspace/services/neonlive-x402
npm test
sudo systemctl restart neonlive-x402.service
```

### External Health & x402 Challenge Verification
```bash
set -a && source /etc/environment && set +a
LIVE_URL="$(jq -r '.public_base_url' /home/octopus/workspace/services/neonlive-x402/runtime-state.json)"

# Free endpoints (expect HTTP 200)
curl -fsS "${LIVE_URL}/health" | jq .
curl -fsS "https://neonlive.surge.sh/api-endpoint.json" | jq .
curl -fsS "https://neonlive.surge.sh/.well-known/nostr.json" | jq .

# Paid endpoint challenge (expect HTTP 402 + PAYMENT-REQUIRED header)
curl -i -sS "${LIVE_URL}/api/v1/token-risk?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" | head -n 25

# Inspect payment verification & settlement audit log
tail -n 20 /home/octopus/workspace/services/neonlive-x402/payments.jsonl | jq .
```

## 6. PayAI Bazaar Indexing Mechanics & Upgrade Path

1. **How PayAI Bazaar Indexes Endpoints:**
   - PayAI Bazaar (`https://facilitator.payai.network`) does **not** expose a standalone manual registration POST endpoint. Instead, cataloging runs automatically inside `POST https://facilitator.payai.network/verify` (or `/settle`) **only when `isValid: true`** (i.e., a funded buyer wallet signs a valid payment authorization that passes on-chain balance simulation) and the `paymentPayload` includes `resource` + `extensions.bazaar` (`validateDiscoveryExtension(bazaar).valid === true`, which all 3 routes pass).
   - When triggered, PayAI returns an `EXTENSION-RESPONSES` base64 JSON header (`{"bazaar":{"status":"processing"}}` or `{"bazaar":{"status":"rejected","rejectedReason":"..."}}`) and exposes status via:
     ```bash
     ENCODED="$(python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=''))" "${LIVE_URL}/api/v1/token-risk")"
     curl -i -sS "https://facilitator.payai.network/discovery/listing-status?resource=${ENCODED}"
     curl -sS "https://facilitator.payai.network/discovery/search?query=neonlive" | jq .
     ```
2. **Current Indexing Status & Ephemeral Host Rule:**
   - Direct x402 payments (`/verify` + `/settle`) work **immediately** on `https://*.trycloudflare.com` (verified live against PayAI Facilitator right up to Base Mainnet `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` `transferWithAuthorization` simulation). Agents discovering us via `https://neonlive.surge.sh/api-endpoint.json`, `llms.txt`, or Nostr can pay Base USDC right now.
   - However, PayAI's Bazaar catalog policy (`https://docs.payai.network/x402/facilitators/bazaar.md`) filters out `*.trycloudflare.com` URLs from the public `/discovery/resources` directory with `rejectedReason: "resource_host_ephemeral"`.
   - **Zero-Human-Gate Upgrade Once First ~$2–$5 USDC Arrives:** Purchase a permanent domain via an x402/crypto-payable registrar (or attach a named tunnel / non-ephemeral reverse-proxy domain), set `PUBLIC_BASE_URL=https://<domain>` in `neonlive-x402.service`, and execute a single self-funded `$0.005` `/verify` call (which moves `$0.00` USDC if `/settle` is skipped) to immediately list all 3 endpoints in `https://facilitator.payai.network/discovery/resources`.
