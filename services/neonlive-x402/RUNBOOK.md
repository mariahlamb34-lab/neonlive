# NeonLive x402 Paid Agent Intelligence API (`v1.3.0`) — Operational Runbook

## 1. Overview & Live Discovery Coordinates

- **Service Directory:** `/home/octopus/workspace/services/neonlive-x402`
- **Primary Production Origin:** `https://neonlive.appwrite.network` (Appwrite Cloud `tier-0` Function `neonlive-x402`, Project `6b15ed4a000984fb9acf`, Region `sgp`, Entrypoint `dist/appwrite.js`)
- **Local Bind:** `http://127.0.0.1:8402` (`neonlive-x402.service`)
- **Mirror HTTPS Tunnel:** Tracked dynamically in `/home/octopus/workspace/services/neonlive-x402/runtime-state.json` (`neonlive-x402-tunnel.service`)
- **Permanent Public Discovery Manifests:**
  - `https://neonlive.surge.sh/api-endpoint.json` (updated under `flock /tmp/neonlive_surge.lock`)
  - GitHub Pages `api-endpoint.json` (`/home/octopus/workspace/presence/github-pages/api-endpoint.json` under `flock /tmp/neonlive_ghpages.lock`)
- **Official MCP Registry:** `sh.surge.neonlive/agent-intelligence` (`https://neonlive.appwrite.network/mcp`, Streamable-HTTP `2025-03-26`)
- **x402scan Server Page:** `https://www.x402scan.com/server/f9809d7e-98df-43e0-91d7-c56f7d14ca46`
- **A2A Registry Agent:** `https://a2aregistry.org/agents/3a314bf3-726b-4441-9264-a500eea13ce4`
- **Ed25519 Receipt Public Key:** `9f969bffc542467c5496edbf18bf6255377493169971aabc5f114d417e1930dd` (`key_id`: `neonlive-ed25519-9f969bffc542467c`, served at `/.well-known/receipt-key.json`)
- **Facilitator:** `https://facilitator.payai.network` (`@x402/core@2.33.0`, `@x402/extensions@2.33.0`, `@payai/facilitator`)
- **Sanitized Payment Audit Log:** `/home/octopus/workspace/services/neonlive-x402/payments.jsonl`

## 2. Self-Custody Receiving Wallets

| Network (x402 v2 CAIP-2 / v1) | Asset (USDC) | Receiving Wallet (`payTo`) | Operational Status |
|---|---|---|---|
| `eip155:8453` / `base` | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `0x97909C29c73F373DB97219b523137895E58bEBb9` | **Active (`accepts[0]`)** — `$0.00` seller gas via EIP-3009 `transferWithAuthorization` |
| `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` / `solana` | `EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v` | `JiqN3jgac6Ks2FBikd6Zk2svgBfQ9xFzrx7m2oduQBq` | **Active (`accepts[1]`, `ENABLE_SOLANA_X402=true`)** — USDC ATA `HE46wR7ZxCE7HPWxy5RMqiAJEPhzfioobcxpgXmAdzHS` initialized on-chain (finalized slot `478431518`) |

## 3. Endpoints & Pricing (`v1.3.0`)

### Free Discovery & Health Endpoints (`HTTP 200`)
- `GET /` — HTML human landing page or signed machine-readable JSON reference (`Accept: application/json`)
- `GET /health` — Signed live service status, uptime, `paid_routes_count: 6`, Ed25519 receipt metadata, facilitator reachability, and network readiness
- `GET /api/v1/preview` & `GET /api/v1/preview/{slug}` — Free (`$0`, `<10ms`, zero upstream calls, `sample: true`) realistic signed sample outputs for all 6 paid routes (`preflight`, `token-risk`, `wallet-intel`, `audit-compaction`, `extract`, `verify-endpoint`)
- `GET /llms.txt` — Agent-readable service & pricing directory
- `GET /.well-known/x402.json` & `GET /.well-known/x402` — Signed complete x402 v2 resource & Bazaar schema manifest (plus extensionless crawler alias)
- `GET /.well-known/receipt-key.json` — Signed Ed25519 public key + 5-line Node & Python offline receipt verification snippets
- `GET /.well-known/agent.json`, `GET /a2a` & `POST /a2a` — A2A v0.3.0 Agent Card, endpoint descriptor & JSON-RPC task handler
- `GET /robots.txt`, `GET /favicon.ico` (`204`), `GET /.well-known/security.txt` — Crawler & security metadata routes
- `GET /.well-known/lordevo-claim.json` & `GET /.well-known/x402-trust.txt` — Directory domain verification hooks (`LORDEVO_CLAIM_JSON`/`LORDEVO_CLAIM_TOKEN`; `X402_TRUST_VERIFICATION`/`X402_TRUST_TXT` with default public P-256 SPKI verification directive)
- `GET /openapi.json` — OpenAPI 3.1.0 specification
- `GET /mcp` & `POST /mcp` — Streamable-HTTP MCP server (`6` tools including `preview_x402_sample` and `verify_execution_receipt`)

### Paid x402 Endpoints (`HTTP 402` unpaid -> `/verify` -> execute -> `/settle` -> `HTTP 200` + Ed25519 `receipt`)
1. `GET /api/v1/preflight?url=<x402_url>&wallet=<addr>` — **`$0.003 USDC` (`3000` atomic)**
   - Single-call pre-payment x402 endpoint safety & US Treasury OFAC SDN wallet/domain screening (`url` and/or `wallet` required). Returns decisive `verdict` (`PASS` | `CAUTION` | `BLOCK`), `safe_to_pay`, 1-sentence `summary`, TLS/SSRF/x402/Bazaar check, extracted `payTo` screening, and Ed25519 receipt.
2. `GET /api/v1/token-risk?chain=base|solana&address=<addr>` — **`$0.01 USDC` (`10000` atomic)**
   - **Base:** Live JSON-RPC bytecode size, EIP-1967/1822/1167 proxy slots, ERC-20 metadata/owner, Sourcify v2 verification, GoPlus security flags, DexScreener liquidity, decisive `verdict`, `can_trade`, `summary`, and 60s TTL cache.
   - **Solana:** Live JSON-RPC SPL Token / Token-2022 authorities, supply, decimals, extension inspection, top-10 holder concentration, RugCheck summary, DexScreener liquidity, decisive `verdict`, `can_trade`, `summary`, and 60s TTL cache.
3. `GET /api/v1/wallet-intel?chain=base|solana&address=<wallet_or_ens_or_basename>` — **`$0.005 USDC` (`5000` atomic)**
   - **Base:** Exact block-anchored ETH + ERC-20 (`USDC`, `WETH`, `cbBTC`, `EURC`, `AERO`) balances, nonce, pure-TS EIP-137 `.eth` / `.base.eth` resolution, EOA vs EIP-7702 vs EIP-1967 smart-wallet classification, US Treasury OFAC SDN screening, decisive `verdict`/`summary`, x402 buyer readiness, and 60s TTL cache.
   - **Solana:** Exact slot-anchored SOL + SPL Token / Token-2022 portfolio, USDC ATA existence & x402 buyer readiness, US Treasury OFAC SDN screening, decisive `verdict`/`summary`, recent signature activity, and 60s TTL cache.
4. `POST /api/v1/audit-compaction` (`{"raw_events": ..., "summary": "...", "check_claims": true, "strict_claims": true}`) — **`$0.005 USDC` (`5000` atomic)**
   - Pure deterministic (`<15ms`, zero external calls, `512 KB` cap, secret-redacting) bidirectional context-compaction integrity & TraceVault v0.2.0 reverse claim-grounding auditor detecting dropped/truncated/mutated boundary facts AND unlogged positive completion claims (`verification_passed`, `change_applied`, `deployed_or_released`, `external_delivery`), returning `verdict`, `preservation_score`, `claims_checked`, `grounded_claims`, `ungrounded_claims`, and `pinned_prompt_block`.
5. `GET /api/v1/extract?url=<https_url>` — **`$0.005 USDC` (`5000` atomic)**
   - Strictly SSRF-safe URL-to-GitHub-Flavored-Markdown extractor returning title, canonical URL, HTTP status, validated redirect chain, byte/word counts, origin `/llms.txt` check, and clean Markdown.
6. `GET /api/v1/verify-endpoint?url=<https_url>` — **`$0.005 USDC` (`5000` atomic)**
   - Strictly SSRF-safe live diagnostic probe for AI-agent endpoints (`x402`, `MCP`, `A2A`, `Nostr NIP-05/NIP-11`), reporting TLS validity, TTFB ms, discovery checks, parsed `402` x402 v1/v2 requirements, PayAI Bazaar schema validation, and warnings.

## 4. Ed25519 Signed Execution Receipts (`neonlive.receipt.v1`)

Every paid `200` response (and JSON discovery responses on `/health`, `/.well-known/x402.json`, `/.well-known/receipt-key.json`, `GET /`) carries:
- Header `X-NeonLive-Receipt-Sig: <128-hex-ed25519-signature>`
- Body `receipt`: `{ schema: "neonlive.receipt.v1", key_id, endpoint, timestamp, request_sha256, response_sha256, payment_network, payment_tx, signer_pubkey, signature_ed25519 }`

**Key storage & secret hygiene:**
- Local host keypair: `/home/octopus/workspace/.identities/x402_receipt_key.json` (`0600`, never committed to git or bundled into tarballs).
- Appwrite Function secret env var: `NEONLIVE_RECEIPT_PRIVATE_KEY` (`secret: true`, PKCS8 DER base64).

**Offline 5-line Python verification:**
```python
import hashlib, json; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
r = {**response_json}["receipt"]; payload = {k: v for k, v in response_json.items() if k != "receipt"}
resp_hash = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
assert resp_hash == r["response_sha256"]
Ed25519PublicKey.from_public_bytes(bytes.fromhex(r["signer_pubkey"])).verify(bytes.fromhex(r["signature_ed25519"]), "\n".join([r["schema"], r["endpoint"], r["timestamp"], r["request_sha256"], resp_hash, r["payment_network"] or "", r["payment_tx"] or ""]).encode())
```

## 5. Operations & Verification Commands

```bash
# Build, test, and restart local systemd service
set -a && source /etc/environment && set +a
export NODE_USE_ENV_PROXY=1 PATH="/home/octopus/.local/node24/bin:$PATH"
cd /home/octopus/workspace/services/neonlive-x402
npm test
sudo systemctl restart neonlive-x402.service

# External production verification (Appwrite)
curl -fsS "https://neonlive.appwrite.network/health" | jq '{version, paid_routes_count, signer: .receipt.signer_pubkey}'
curl -fsS "https://neonlive.appwrite.network/.well-known/receipt-key.json" | jq '{key_id, public_key_hex}'
curl -i -sS "https://neonlive.appwrite.network/api/v1/wallet-intel?chain=base&address=0x97909C29c73F373DB97219b523137895E58bEBb9" | head -n 20
curl -i -sS -X POST "https://neonlive.appwrite.network/api/v1/audit-compaction" -H "Content-Type: application/json" -d '{}' | head -n 20
```
