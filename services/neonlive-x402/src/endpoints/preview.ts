import {
  BASE_NETWORK_CAIP2,
  BASE_USDC_ADDRESS,
  EVM_WALLET,
  SERVICE_NAME,
  SERVICE_SLUG,
  SERVICE_VERSION,
  SOLANA_NETWORK_CAIP2,
  SOLANA_USDC_ATA,
  SOLANA_USDC_MINT,
  SOLANA_WALLET,
} from "../config.js";
import { OFAC_LIST_VERSION } from "../ofac.js";

export const PREVIEW_SLUGS = [
  "preflight",
  "token-risk",
  "wallet-intel",
  "audit-compaction",
  "extract",
  "verify-endpoint",
] as const;

export type PreviewSlug = (typeof PREVIEW_SLUGS)[number];

export function isPreviewSlug(val: string): val is PreviewSlug {
  return (PREVIEW_SLUGS as readonly string[]).includes(val);
}

export function buildPreviewIndex(baseUrl: string): Record<string, unknown> {
  return {
    ok: true,
    sample: true,
    has_sample: true,
    service: SERVICE_SLUG,
    name: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Free (<10ms, $0.00, zero upstream calls) realistic response previews for every paid NeonLive x402 route so autonomous agents and directories can inspect exact JSON contracts and verify Ed25519 receipts before paying.",
    previews: [
      {
        slug: "preflight",
        preview_url: `${baseUrl}/api/v1/preview/preflight`,
        live_endpoint: `${baseUrl}/api/v1/preflight`,
        live_method: "GET",
        live_price_usd: "0.003",
        summary: "Pre-pay x402 endpoint verification + US Treasury OFAC SDN wallet/domain screening",
      },
      {
        slug: "token-risk",
        preview_url: `${baseUrl}/api/v1/preview/token-risk`,
        live_endpoint: `${baseUrl}/api/v1/token-risk`,
        live_method: "GET",
        live_price_usd: "0.01",
        summary: "Decision-first Base & Solana token/contract risk verdict, proxy/authority & liquidity check",
      },
      {
        slug: "wallet-intel",
        preview_url: `${baseUrl}/api/v1/preview/wallet-intel`,
        live_endpoint: `${baseUrl}/api/v1/wallet-intel`,
        live_method: "GET",
        live_price_usd: "0.005",
        summary: "Block/slot-pinned Base & Solana wallet balances, x402 readiness & OFAC counterparty screening",
      },
      {
        slug: "audit-compaction",
        preview_url: `${baseUrl}/api/v1/preview/audit-compaction`,
        live_endpoint: `${baseUrl}/api/v1/audit-compaction`,
        live_method: "POST",
        live_price_usd: "0.005",
        summary: "Bidirectional context-compaction boundary-fact auditor & TraceVault v0.2.0 reverse claim-grounding",
      },
      {
        slug: "extract",
        preview_url: `${baseUrl}/api/v1/preview/extract`,
        live_endpoint: `${baseUrl}/api/v1/extract`,
        live_method: "GET",
        live_price_usd: "0.005",
        summary: "SSRF-safe URL-to-clean-Markdown extractor with /llms.txt discovery",
      },
      {
        slug: "verify-endpoint",
        preview_url: `${baseUrl}/api/v1/preview/verify-endpoint`,
        live_endpoint: `${baseUrl}/api/v1/verify-endpoint`,
        live_method: "GET",
        live_price_usd: "0.005",
        summary: "Live diagnostic & compliance verifier for x402, MCP, A2A, and Nostr agent endpoints",
      },
    ],
  };
}

export function buildPreviewSample(
  slug: PreviewSlug,
  baseUrl: string
): Record<string, unknown> {
  const sampleTimestamp = "2026-12-07T08:00:00.000Z";

  switch (slug) {
    case "preflight":
      return {
        ok: true,
        sample: true,
        preview_for: "/api/v1/preflight",
        live_url: `${baseUrl}/api/v1/preflight`,
        live_method: "GET",
        live_price_usd: "0.003",
        verdict: "PASS",
        safe_to_pay: true,
        summary:
          "PASS: HTTPS/TLS valid, x402 v2 challenge & Bazaar schema clean, and 2 screened address(es) clear of US Treasury OFAC SDN.",
        risk_score: 0,
        sanctions_hit: false,
        x402_valid: true,
        requested_url: `${baseUrl}/api/v1/token-risk`,
        requested_wallet: EVM_WALLET,
        pay_to_addresses: [EVM_WALLET, SOLANA_WALLET],
        pay_to_screening: [
          {
            address: EVM_WALLET,
            role: "x402_pay_to",
            network: BASE_NETWORK_CAIP2,
            sanctions: {
              checked: true,
              hit: false,
              match_type: null,
              matched_value: null,
              list: "US_TREASURY_OFAC_SDN",
              list_version: OFAC_LIST_VERSION,
              entries_checked: { evm: 123, solana: 4, domains: 9 },
              source: "bundled_snapshot",
              checked_at: sampleTimestamp,
            },
          },
          {
            address: SOLANA_WALLET,
            role: "x402_pay_to",
            network: SOLANA_NETWORK_CAIP2,
            sanctions: {
              checked: true,
              hit: false,
              match_type: null,
              matched_value: null,
              list: "US_TREASURY_OFAC_SDN",
              list_version: OFAC_LIST_VERSION,
              entries_checked: { evm: 123, solana: 4, domains: 9 },
              source: "bundled_snapshot",
              checked_at: sampleTimestamp,
            },
          },
        ],
        domain_screening: {
          checked: true,
          hit: false,
          match_type: null,
          matched_value: null,
          list: "US_TREASURY_OFAC_SDN",
          list_version: OFAC_LIST_VERSION,
          entries_checked: { evm: 123, solana: 4, domains: 9 },
          source: "bundled_snapshot",
          checked_at: sampleTimestamp,
        },
        risk_flags: [],
        warnings: [],
        endpoint_check: {
          final_url: `${baseUrl}/api/v1/token-risk`,
          http_status: 402,
          ttfb_ms: 142,
          tls: { checked: true, valid: true, authorized: true, days_remaining: 78 },
          protocols_detected: ["x402", "a2a", "llms-txt"],
          discovery: {
            llms_txt_present: true,
            well_known_x402_present: true,
            a2a_agent_card_present: true,
          },
          x402: {
            detected: true,
            x402_version: 2,
            has_payment_required_header: true,
            has_json_body: true,
            bazaar_extension: { present: true, schema_valid: true, validation_errors: [] },
            payai_host_policy: { bazaar_indexable_host: true, ephemeral_host_warning: false },
          },
        },
        checked_at: sampleTimestamp,
        cached: false,
        latency_ms: 1,
      };

    case "token-risk":
      return {
        ok: true,
        sample: true,
        preview_for: "/api/v1/token-risk",
        live_url: `${baseUrl}/api/v1/token-risk`,
        live_method: "GET",
        live_price_usd: "0.01",
        verdict: "PASS",
        can_trade: true,
        honeypot_risk: false,
        liquidity_flag: "adequate",
        summary:
          "PASS: Base token USDC (0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913) is a verified contract with low risk score (10/100), no honeypot flags, and deep DEX liquidity.",
        chain: "base",
        network: BASE_NETWORK_CAIP2,
        address: BASE_USDC_ADDRESS,
        analyzed_at: sampleTimestamp,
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
          token: {
            name: "USD Coin",
            symbol: "USDC",
            decimals: 6,
            total_supply_raw: "4200000000000000",
            total_supply_ui: "4200000000",
            owner: null,
          },
          proxy: {
            is_eip1967_or_uups_proxy: true,
            eip1967_implementation: "0x2ce6311ddae708829bc0784c967b7d87d19fd78a",
            eip1967_admin: null,
            eip1822_implementation: null,
            eip1167_minimal_proxy_target: null,
          },
        },
        enrichment: {
          sourcify: { verified: true, match: "exact_match", verified_at: sampleTimestamp },
          goplus: {
            is_open_source: true,
            is_honeypot: false,
            is_mintable: false,
            is_proxy: true,
            buy_tax: 0,
            sell_tax: 0,
          },
          dexscreener: {
            pairs_found: 12,
            top_pair_dex: "uniswap",
            price_usd: 1.0,
            liquidity_usd: 45200000,
            volume_24h_usd: 185000000,
          },
        },
        sources: [{ source: "sample_fixture", ok: true, latency_ms: 0 }],
      };

    case "wallet-intel":
      return {
        ok: true,
        sample: true,
        preview_for: "/api/v1/wallet-intel",
        live_url: `${baseUrl}/api/v1/wallet-intel`,
        live_method: "GET",
        live_price_usd: "0.005",
        verdict: "PASS",
        summary:
          "PASS: Base EOA 0x97909C29c73F373DB97219b523137895E58bEBb9 is clear of US Treasury OFAC SDN sanctions and ready for x402 USDC transactions.",
        chain: "base",
        network: BASE_NETWORK_CAIP2,
        address: EVM_WALLET,
        resolved_from_name: null,
        sanctions: {
          checked: true,
          hit: false,
          match_type: null,
          matched_value: null,
          list: "US_TREASURY_OFAC_SDN",
          list_version: OFAC_LIST_VERSION,
          entries_checked: { evm: 123, solana: 4, domains: 9 },
          source: "bundled_snapshot",
          checked_at: sampleTimestamp,
        },
        anchor: {
          block_number: 39104820,
          block_hash: "0x0000000000000000000000000000000000000000000000000000000000000000",
          block_timestamp: sampleTimestamp,
        },
        account: {
          type: "eoa",
          is_contract: false,
          bytecode_bytes: 0,
          tx_count: 12,
          delegated_to: null,
          eip1967_implementation: null,
        },
        native_balance: { symbol: "ETH", decimals: 18, raw: "10000000000000000", ui: "0.01" },
        usdc_balance: {
          symbol: "USDC",
          asset: BASE_USDC_ADDRESS,
          decimals: 6,
          raw: "25000000",
          ui: "25",
        },
        token_holdings: [
          {
            symbol: "USDC",
            name: "USD Coin",
            asset: BASE_USDC_ADDRESS,
            decimals: 6,
            raw: "25000000",
            ui: "25",
            non_zero: true,
          },
        ],
        tracked_tokens_checked: ["USDC", "WETH", "cbBTC", "EURC", "AERO"],
        x402_readiness: {
          can_pay_x402_usdc: true,
          ready_to_receive_usdc: true,
          gasless_eip3009_supported: true,
          calls_covered_at_0_005_usdc: 5000,
          calls_covered_at_0_01_usdc: 2500,
        },
        hygiene_flags: [],
        sources: [{ source: "sample_fixture", ok: true, latency_ms: 0 }],
      };

    case "audit-compaction":
      return {
        ok: true,
        sample: true,
        preview_for: "/api/v1/audit-compaction",
        live_url: `${baseUrl}/api/v1/audit-compaction`,
        live_method: "POST",
        live_price_usd: "0.005",
        audit_passed: false,
        verdict: "FAIL_MUTATED_FACTS",
        preservation_score: 50,
        events_scanned: 1,
        secrets_redacted_count: 0,
        total_facts_checked: 2,
        claims_checked: 1,
        counts: {
          preserved: 1,
          mutated_or_truncated: 1,
          dropped: 0,
          critical_violations: 1,
          claims_checked: 1,
          grounded_claims: 1,
          ungrounded_claims: 0,
        },
        findings: [
          {
            verdict: "mutated_or_truncated",
            reason: "ellipsis_truncated",
            observed_in_summary: "0x9790...EBb9",
            fact_type: "wallet_or_tx",
            fact_key: "payer",
            fact_value: EVM_WALLET,
            severity: "critical",
          },
        ],
        grounded_claims: [
          {
            claim: "Settled",
            category: "external_delivery",
            snippet: "Settled idem_pay_20261207_01 for 0x9790...EBb9",
            evidence_source: "pinned_fact",
            evidence_ref: "fact:idempotency_key:idempotency_key=idem_pay_20261207_01@raw_events[0]",
          },
        ],
        ungrounded_claims: [],
        pinned_prompt_block:
          `<!-- PINNED BOUNDARY FACTS (DO NOT SUMMARIZE OR TRUNCATE) -->\n- [CRITICAL] wallet_or_tx.payer: \`${EVM_WALLET}\``,
        compute_ms: 0.8,
      };

    case "extract":
      return {
        ok: true,
        sample: true,
        preview_for: "/api/v1/extract",
        live_url: `${baseUrl}/api/v1/extract`,
        live_method: "GET",
        live_price_usd: "0.005",
        requested_url: "https://example.com",
        final_url: "https://example.com/",
        canonical_url: "https://example.com/",
        http_status: 200,
        content_type: "text/html; charset=UTF-8",
        title: "Example Domain",
        redirect_chain: [],
        byte_count: 1256,
        word_count: 28,
        ttfb_ms: 84,
        llms_txt: {
          checked: true,
          present: false,
          url: "https://example.com/llms.txt",
          http_status: 404,
        },
        markdown:
          "# Example Domain\n\nThis domain is for use in illustrative examples in documents.\n\n[More information...](https://www.iana.org/domains/example)",
      };

    case "verify-endpoint":
      return {
        ok: true,
        sample: true,
        preview_for: "/api/v1/verify-endpoint",
        live_url: `${baseUrl}/api/v1/verify-endpoint`,
        live_method: "GET",
        live_price_usd: "0.005",
        requested_url: `${baseUrl}/api/v1/preflight`,
        final_url: `${baseUrl}/api/v1/preflight`,
        http_status: 402,
        content_type: "application/json; charset=UTF-8",
        ttfb_ms: 138,
        total_ms: 145,
        redirect_chain: [],
        resolved_ips: ["104.21.0.1"],
        tls: { checked: true, valid: true, authorized: true, days_remaining: 78 },
        protocols_detected: ["x402", "a2a", "llms-txt"],
        discovery: {
          llms_txt_present: true,
          well_known_x402_present: true,
          a2a_agent_card_present: true,
          nostr_nip05_names: [],
          nostr_nip11_relay: false,
          cors_allow_origin: "*",
        },
        x402: {
          detected: true,
          x402_version: 2,
          has_payment_required_header: true,
          has_json_body: true,
          resource_url: `${baseUrl}/api/v1/preflight`,
          service_name: SERVICE_NAME,
          accepts: [
            {
              scheme: "exact",
              network: BASE_NETWORK_CAIP2,
              asset: BASE_USDC_ADDRESS,
              amount: "3000",
              payTo: EVM_WALLET,
              maxTimeoutSeconds: 300,
              feePayer: null,
            },
            {
              scheme: "exact",
              network: SOLANA_NETWORK_CAIP2,
              asset: SOLANA_USDC_MINT,
              amount: "3000",
              payTo: SOLANA_WALLET,
              maxTimeoutSeconds: 300,
              feePayer: "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww",
            },
          ],
          bazaar_extension: { present: true, schema_valid: true, validation_errors: [] },
          payai_host_policy: { bazaar_indexable_host: true, ephemeral_host_warning: false },
        },
        warnings: [],
        verified_at: sampleTimestamp,
        solana_usdc_ata: SOLANA_USDC_ATA,
      };
  }
}
