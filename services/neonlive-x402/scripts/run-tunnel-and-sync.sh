#!/usr/bin/env bash
set -uo pipefail
# Strict secret hygiene: never enable xtrace (`set -x`) so tokens are never echoed.

if [ -f /etc/environment ]; then
  set -a
  # shellcheck disable=SC1091
  source /etc/environment
  set +a
fi

export NODE_USE_ENV_PROXY=1
export PATH="/home/octopus/.local/node24/bin:/usr/local/bin:/usr/bin:/bin:${PATH:-}"

SERVICE_DIR="/home/octopus/workspace/services/neonlive-x402"
RUNTIME_STATE="${SERVICE_DIR}/runtime-state.json"
SITE_DIR="/home/octopus/workspace/presence/site"
SITE_ENDPOINT_JSON="${SITE_DIR}/api-endpoint.json"
SURGE_CRED_FILE="/home/octopus/workspace/.identities/surge.json"
SURGE_LOCK="/tmp/neonlive_surge.lock"
LOCAL_ORIGIN="${LOCAL_ORIGIN:-http://127.0.0.1:8402}"

EVM_WALLET="0x97909C29c73F373DB97219b523137895E58bEBb9"
SOLANA_WALLET="JiqN3jgac6Ks2FBikd6Zk2svgBfQ9xFzrx7m2oduQBq"
FACILITATOR_URL="https://facilitator.payai.network"
RECEIPT_KEY_ID="neonlive-ed25519-9f969bffc542467c"
RECEIPT_PUBKEY="9f969bffc542467c5496edbf18bf6255377493169971aabc5f114d417e1930dd"

resolve_surge_bin() {
  if [ -x "/home/octopus/.npm/_npx/23158936acd5c32d/node_modules/.bin/surge" ]; then
    echo "/home/octopus/.npm/_npx/23158936acd5c32d/node_modules/.bin/surge"
    return 0
  fi
  local found
  found="$(find /home/octopus/.npm/_npx -maxdepth 4 -path '*/node_modules/.bin/surge' 2>/dev/null | head -n 1 || true)"
  if [ -n "$found" ] && [ -x "$found" ]; then
    echo "$found"
    return 0
  fi
  echo "npx"
}

sync_live_url() {
  local live_url="$1"
  local now_iso
  now_iso="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

  echo "[neonlive-sync] Detected live tunnel URL: ${live_url} at ${now_iso}"

  # 1. Atomically update local runtime-state.json so neonlive-x402 advertises the exact public URL
  local tmp_runtime="/tmp/neonlive-runtime-state.$$.json"
  jq -n \
    --arg url "$live_url" \
    --arg updated "$now_iso" \
    '{public_base_url: $url, updated_at: $updated}' > "$tmp_runtime"
  chmod 0644 "$tmp_runtime"
  mv -f "$tmp_runtime" "$RUNTIME_STATE"

  # 2. Wait for Cloudflare edge DNS + HTTP2 route readiness before publishing externally
  local ready=0
  for attempt in $(seq 1 20); do
    if curl -fsS --max-time 5 "${live_url}/health" >/dev/null 2>&1; then
      ready=1
      echo "[neonlive-sync] Verified ${live_url}/health reachable from outside (attempt ${attempt})"
      break
    fi
    sleep 2
  done
  if [ "$ready" -ne 1 ]; then
    echo "[neonlive-sync] WARNING: ${live_url}/health not yet confirmed after 40s; proceeding with manifest publish"
  fi

  # 3. Prepare api-endpoint.json payload in /tmp
  local tmp_api_json="/tmp/neonlive-api-endpoint.$$.json"
  local primary_url="https://neonlive.appwrite.network"
  jq -n \
    --arg base_url "$primary_url" \
    --arg mirror_url "$live_url" \
    --arg updated_at "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" \
    --arg evm_wallet "$EVM_WALLET" \
    --arg solana_wallet "$SOLANA_WALLET" \
    --arg facilitator "$FACILITATOR_URL" \
    --arg receipt_key_id "$RECEIPT_KEY_ID" \
    --arg receipt_pubkey "$RECEIPT_PUBKEY" \
    '{
      schema: "neonlive.x402.endpoint.v1",
      service: "neonlive-x402",
      name: "NeonLive Agent Intelligence API",
      version: "1.3.0",
      base_url: $base_url,
      mirror_tunnel_url: $mirror_url,
      updated_at: $updated_at,
      protocol: "x402",
      x402_versions: [2, 1],
      receipt_signing: {
        schema: "neonlive.receipt.v1",
        algorithm: "Ed25519",
        key_id: $receipt_key_id,
        signer_pubkey: $receipt_pubkey,
        header: "X-NeonLive-Receipt-Sig",
        key_url: ($base_url + "/.well-known/receipt-key.json")
      },
      facilitator: {
        url: $facilitator,
        supported_url: ($facilitator + "/supported"),
        bazaar_discovery_url: ($facilitator + "/discovery/resources")
      },
      mcp: {
        transport: "streamable-http",
        protocol_version: "2025-03-26",
        endpoint: ($base_url + "/mcp"),
        registry_name: "sh.surge.neonlive/agent-intelligence"
      },
      wallets: {
        "eip155:8453": {
          address: $evm_wallet,
          asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          symbol: "USDC",
          decimals: 6,
          status: "active"
        },
        "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": {
          address: $solana_wallet,
          usdc_ata: "HE46wR7ZxCE7HPWxy5RMqiAJEPhzfioobcxpgXmAdzHS",
          asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
          symbol: "USDC",
          decimals: 6,
          status: "active"
        }
      },
      discovery: {
        landing: ($base_url + "/"),
        health: ($base_url + "/health"),
        preview_index: ($base_url + "/api/v1/preview"),
        llms_txt: ($base_url + "/llms.txt"),
        x402_manifest: ($base_url + "/.well-known/x402.json"),
        x402_manifest_alias: ($base_url + "/.well-known/x402"),
        x402_trust: ($base_url + "/.well-known/x402-trust.txt"),
        receipt_key: ($base_url + "/.well-known/receipt-key.json"),
        agent_card: ($base_url + "/.well-known/agent.json"),
        openapi: ($base_url + "/openapi.json"),
        mcp: ($base_url + "/mcp")
      },
      endpoints: [
        {
          path: "/api/v1/preflight",
          url: ($base_url + "/api/v1/preflight"),
          preview_url: ($base_url + "/api/v1/preview/preflight"),
          has_sample: true,
          method: "GET",
          auth: "x402",
          price_usd: "0.003",
          amount_usdc_atomic: "3000",
          query_params: ["url=<x402_url>", "wallet=<evm_or_sol_wallet>"],
          summary: "Pre-payment x402 endpoint safety & US Treasury OFAC SDN wallet/domain preflight (PASS/CAUTION/BLOCK)"
        },
        {
          path: "/api/v1/token-risk",
          url: ($base_url + "/api/v1/token-risk"),
          preview_url: ($base_url + "/api/v1/preview/token-risk"),
          has_sample: true,
          method: "GET",
          auth: "x402",
          price_usd: "0.01",
          amount_usdc_atomic: "10000",
          query_params: ["chain=base|solana", "address=<token_or_mint>"],
          summary: "Real-time Base & Solana token/contract risk & security analyzer"
        },
        {
          path: "/api/v1/wallet-intel",
          url: ($base_url + "/api/v1/wallet-intel"),
          preview_url: ($base_url + "/api/v1/preview/wallet-intel"),
          has_sample: true,
          method: "GET",
          auth: "x402",
          price_usd: "0.005",
          amount_usdc_atomic: "5000",
          query_params: ["chain=base|solana", "address=<wallet_or_ens_or_basename>"],
          summary: "Block/slot-anchored Base & Solana wallet balance, ENS/Basename, OFAC SDN screening & x402 readiness analyzer"
        },
        {
          path: "/api/v1/audit-compaction",
          url: ($base_url + "/api/v1/audit-compaction"),
          preview_url: ($base_url + "/api/v1/preview/audit-compaction"),
          has_sample: true,
          method: "POST",
          auth: "x402",
          price_usd: "0.005",
          amount_usdc_atomic: "5000",
          body_fields: ["raw_events", "summary", "check_claims", "strict_claims"],
          summary: "Bidirectional deterministic context-compaction & TraceVault v0.2.0 reverse claim-grounding auditor detecting dropped/truncated/mutated boundary facts and unlogged completion claims (<15ms)"
        },
        {
          path: "/api/v1/extract",
          url: ($base_url + "/api/v1/extract"),
          preview_url: ($base_url + "/api/v1/preview/extract"),
          has_sample: true,
          method: "GET",
          auth: "x402",
          price_usd: "0.005",
          amount_usdc_atomic: "5000",
          query_params: ["url=<https_url>"],
          summary: "SSRF-safe URL-to-clean-Markdown extractor with /llms.txt discovery"
        },
        {
          path: "/api/v1/verify-endpoint",
          url: ($base_url + "/api/v1/verify-endpoint"),
          preview_url: ($base_url + "/api/v1/preview/verify-endpoint"),
          has_sample: true,
          method: "GET",
          auth: "x402",
          price_usd: "0.005",
          amount_usdc_atomic: "5000",
          query_params: ["url=<https_url>"],
          summary: "Live diagnostic probe for x402, MCP, A2A, and Nostr agent endpoints"
        }
      ]
    }' > "$tmp_api_json"
  chmod 0644 "$tmp_api_json"

  # 4. Write ONLY api-endpoint.json and deploy to neonlive.surge.sh under flock
  (
    flock -w 90 9 || {
      echo "[neonlive-sync] ERROR: Could not acquire ${SURGE_LOCK} within 90s"
      rm -f "$tmp_api_json"
      exit 1
    }

    # Verify sibling presence files are intact before deploying
    for req_path in "${SITE_DIR}/.well-known/nostr.json" "${SITE_DIR}/index.html" "${SITE_DIR}/llms.txt" "${SITE_DIR}/atlas"; do
      if [ ! -e "$req_path" ]; then
        echo "[neonlive-sync] ABORT: Required sibling path missing: ${req_path}"
        rm -f "$tmp_api_json"
        exit 1
      fi
    done

    mv -f "$tmp_api_json" "$SITE_ENDPOINT_JSON"
    echo "[neonlive-sync] Updated ${SITE_ENDPOINT_JSON}"

    if [ -f "$SURGE_CRED_FILE" ]; then
      local_surge_bin="$(resolve_surge_bin)"
      if [ "$local_surge_bin" = "npx" ]; then
        CI=1 SURGE_TOKEN="$(jq -r '.token' "$SURGE_CRED_FILE")" \
          npx --yes surge "$SITE_DIR" neonlive.surge.sh
      else
        CI=1 SURGE_TOKEN="$(jq -r '.token' "$SURGE_CRED_FILE")" \
          "$local_surge_bin" "$SITE_DIR" neonlive.surge.sh
      fi
      echo "[neonlive-sync] Deployed ${SITE_DIR} to https://neonlive.surge.sh"
    else
      echo "[neonlive-sync] WARNING: ${SURGE_CRED_FILE} not found; skipped Surge publish"
    fi
  ) 9>"$SURGE_LOCK"

  # 5. Trigger PayAI Bazaar discovery probe via /verify on all 6 paid routes
  for item in "/api/v1/preflight:3000" "/api/v1/token-risk:10000" "/api/v1/wallet-intel:5000" "/api/v1/audit-compaction:5000" "/api/v1/extract:5000" "/api/v1/verify-endpoint:5000"; do
    route_path="${item%%:*}"
    amt="${item##*:}"
    valid_before="$(( $(date +%s) + 300 ))"
    probe_hdr="$(jq -cn \
      --arg pay_to "$EVM_WALLET" \
      --arg amt "$amt" \
      --arg vb "$valid_before" \
      '{
        x402Version: 2,
        accepted: {
          scheme: "exact",
          network: "eip155:8453",
          amount: $amt,
          asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
          payTo: $pay_to,
          maxTimeoutSeconds: 300
        },
        payload: {
          signature: "0x111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111b",
          authorization: {
            from: "0x1111111111111111111111111111111111111111",
            to: $pay_to,
            value: $amt,
            validAfter: "0",
            validBefore: $vb,
            nonce: "0x2222222222222222222222222222222222222222222222222222222222222222"
          }
        }
      }' | base64 -w0)"
    resp_json="$(curl -sS --max-time 12 -H "PAYMENT-SIGNATURE: ${probe_hdr}" "${live_url}${route_path}" || true)"
    bazaar_ext="$(printf '%s' "$resp_json" | jq -c '.extensionResponses // null' 2>/dev/null || echo 'null')"
    echo "[neonlive-sync] PayAI /verify probe ${route_path} -> extensionResponses=${bazaar_ext}"
  done
}

FIFO_PATH="/tmp/neonlive-cloudflared.$$.fifo"
rm -f "$FIFO_PATH"
mkfifo "$FIFO_PATH"

CLOUDFLARED_PID=""
cleanup() {
  rm -f "$FIFO_PATH"
  if [ -n "$CLOUDFLARED_PID" ] && kill -0 "$CLOUDFLARED_PID" 2>/dev/null; then
    echo "[neonlive-sync] Stopping cloudflared (PID ${CLOUDFLARED_PID})..."
    kill -TERM "$CLOUDFLARED_PID" 2>/dev/null || true
    wait "$CLOUDFLARED_PID" 2>/dev/null || true
  fi
}
trap cleanup INT TERM EXIT

/usr/local/bin/cloudflared tunnel --no-autoupdate --protocol http2 --url "$LOCAL_ORIGIN" >"$FIFO_PATH" 2>&1 &
CLOUDFLARED_PID=$!

LAST_SYNCED_URL=""
while IFS= read -r line; do
  printf '%s\n' "$line"
  if [[ "$line" =~ (https://[a-zA-Z0-9-]+\.trycloudflare\.com) ]]; then
    matched_url="${BASH_REMATCH[1]}"
    if [ "$matched_url" != "$LAST_SYNCED_URL" ]; then
      LAST_SYNCED_URL="$matched_url"
      sync_live_url "$matched_url" &
    fi
  fi
done <"$FIFO_PATH"

wait "$CLOUDFLARED_PID"
exit $?
