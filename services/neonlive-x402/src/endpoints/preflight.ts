import { sanitizeQueryScalar } from "../config.js";
import {
  type OfacScreenResult,
  screenOfacAddress,
  screenOfacDomain,
} from "../ofac.js";
import { InputValidationError, type RiskFlag } from "./tokenRisk.js";
import { verifyAgentEndpoint } from "./verifyEndpoint.js";

export type PreflightVerdict = "PASS" | "CAUTION" | "BLOCK";

export interface PreflightResult {
  ok: true;
  verdict: PreflightVerdict;
  safe_to_pay: boolean;
  summary: string;
  risk_score: number;
  sanctions_hit: boolean;
  x402_valid: boolean | null;
  requested_url: string | null;
  requested_wallet: string | null;
  pay_to_addresses: string[];
  pay_to_screening: Array<{
    address: string;
    role: "explicit_wallet" | "x402_pay_to" | "x402_fee_payer";
    network: string | null;
    sanctions: OfacScreenResult;
  }>;
  domain_screening: OfacScreenResult | null;
  risk_flags: RiskFlag[];
  warnings: string[];
  endpoint_check: {
    final_url: string;
    http_status: number;
    ttfb_ms: number;
    tls: unknown;
    protocols_detected: string[];
    discovery: unknown;
    x402: unknown;
  } | null;
  checked_at: string;
  cached: boolean;
  latency_ms: number;
}

interface PreflightCacheEntry {
  expiresAt: number;
  payload: PreflightResult;
}

const PREFLIGHT_CACHE_TTL_MS = 60_000;
const PREFLIGHT_CACHE_MAX_ENTRIES = 256;
const preflightCache = new Map<string, PreflightCacheEntry>();

function isValidWalletAddress(addr: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(addr) || /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(addr);
}

function detectAddressChain(addr: string): "evm" | "solana" {
  return /^0x[0-9a-fA-F]{40}$/.test(addr) ? "evm" : "solana";
}

function setCachedPreflight(key: string, payload: PreflightResult): void {
  if (preflightCache.size >= PREFLIGHT_CACHE_MAX_ENTRIES) {
    const oldestKey = preflightCache.keys().next().value;
    if (oldestKey) preflightCache.delete(oldestKey);
  }
  preflightCache.set(key, {
    expiresAt: Date.now() + PREFLIGHT_CACHE_TTL_MS,
    payload,
  });
}

export async function runPreflightCheck(
  rawUrl?: string,
  rawWallet?: string
): Promise<PreflightResult> {
  const t0 = performance.now();
  const targetUrl = sanitizeQueryScalar(rawUrl);
  const targetWallet = sanitizeQueryScalar(rawWallet);

  if (!targetUrl && !targetWallet) {
    throw new InputValidationError(
      "missing_preflight_target",
      "At least one query parameter ('url' and/or 'wallet') is required"
    );
  }

  if (targetWallet && !isValidWalletAddress(targetWallet)) {
    throw new InputValidationError(
      "invalid_wallet_address",
      "Query parameter 'wallet' must be a valid 0x-prefixed EVM address or base58 Solana public key"
    );
  }

  if (targetUrl) {
    let parsed: URL;
    try {
      parsed = new URL(targetUrl);
    } catch {
      throw new InputValidationError(
        "invalid_url",
        "Query parameter 'url' must be a valid public http:// or https:// URL"
      );
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new InputValidationError(
        "invalid_url_scheme",
        "Query parameter 'url' must use http:// or https://"
      );
    }
  }

  const cacheKey = `${targetUrl || ""}|${targetWallet ? targetWallet.toLowerCase() : ""}`;
  const cached = preflightCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    return {
      ...cached.payload,
      cached: true,
      latency_ms: Math.max(1, Math.round(performance.now() - t0)),
    };
  }

  const riskFlags: RiskFlag[] = [];
  const warnings: string[] = [];
  let riskScore = 0;

  let endpointCheck: Awaited<ReturnType<typeof verifyAgentEndpoint>> | null = null;
  let domainScreening: OfacScreenResult | null = null;
  let x402Valid: boolean | null = null;

  const payToMap = new Map<
    string,
    { address: string; role: "explicit_wallet" | "x402_pay_to" | "x402_fee_payer"; network: string | null }
  >();

  if (targetWallet) {
    payToMap.set(targetWallet.toLowerCase(), {
      address: targetWallet,
      role: "explicit_wallet",
      network: detectAddressChain(targetWallet),
    });
  }

  if (targetUrl) {
    // Runs SSRF check (throws SsrfBlockedError -> 403 pre-settle on unsafe/internal URLs)
    // plus TLS cert inspection, HTTP probe, discovery files, and x402 challenge/Bazaar validation.
    endpointCheck = await verifyAgentEndpoint(targetUrl);

    const finalHost = new URL(endpointCheck.final_url).hostname;
    domainScreening = screenOfacDomain(finalHost);
    if (domainScreening.hit) {
      riskFlags.push({
        code: "OFAC_SANCTIONED_DOMAIN",
        severity: "critical",
        detail: `Hostname '${finalHost}' matches US Treasury OFAC SDN sanctioned domain '${domainScreening.matched_value}'`,
        source: "ofac_sdn",
      });
      warnings.push(`OFAC SDN domain match on '${finalHost}'.`);
      riskScore += 100;
    }

    if (endpointCheck.http_status >= 500) {
      riskFlags.push({
        code: "UPSTREAM_HTTP_5XX",
        severity: "critical",
        detail: `Endpoint returned HTTP ${endpointCheck.http_status}`,
        source: "verify_endpoint",
      });
      warnings.push(`Endpoint returned HTTP ${endpointCheck.http_status}.`);
      riskScore += 75;
    } else if (endpointCheck.http_status >= 400 && endpointCheck.http_status !== 402) {
      riskFlags.push({
        code: "UNEXPECTED_HTTP_4XX",
        severity: "medium",
        detail: `Endpoint returned HTTP ${endpointCheck.http_status} instead of 200 or 402`,
        source: "verify_endpoint",
      });
      warnings.push(`Endpoint returned unexpected HTTP ${endpointCheck.http_status}.`);
      riskScore += 30;
    }

    if (new URL(endpointCheck.final_url).protocol !== "https:") {
      riskFlags.push({
        code: "PLAINTEXT_HTTP_ENDPOINT",
        severity: "high",
        detail: "Endpoint does not use HTTPS",
        source: "verify_endpoint",
      });
      warnings.push("Endpoint uses plaintext HTTP instead of HTTPS.");
      riskScore += 35;
    } else if (endpointCheck.tls.checked && !endpointCheck.tls.valid) {
      riskFlags.push({
        code: "INVALID_TLS_CERTIFICATE",
        severity: "critical",
        detail: `TLS validation failed: ${endpointCheck.tls.authorization_error || "untrusted_or_expired"}`,
        source: "verify_endpoint",
      });
      warnings.push("TLS certificate is invalid or expired.");
      riskScore += 80;
    }

    if (endpointCheck.ttfb_ms > 2500) {
      riskFlags.push({
        code: "HIGH_TTFB_LATENCY",
        severity: "low",
        detail: `Slow endpoint response (TTFB ${endpointCheck.ttfb_ms} ms > 2500 ms)`,
        source: "verify_endpoint",
      });
      warnings.push(`High TTFB latency (${endpointCheck.ttfb_ms} ms).`);
      riskScore += 10;
    }

    if (endpointCheck.x402?.detected) {
      const x = endpointCheck.x402;
      const validAccepts = x.accepts.filter(
        (a) => Boolean(a.scheme && a.network && a.asset && a.amount && a.payTo)
      );
      const hasHeaderIfV2 = x.x402_version !== 2 || x.has_payment_required_header;
      const bazaarOk =
        !x.bazaar_extension.present || x.bazaar_extension.schema_valid !== false;

      x402Valid = validAccepts.length > 0 && hasHeaderIfV2 && bazaarOk;

      if (validAccepts.length === 0) {
        riskFlags.push({
          code: "INVALID_X402_ACCEPTS",
          severity: "critical",
          detail: "HTTP 402 challenge has zero valid payment options in 'accepts'",
          source: "verify_endpoint",
        });
        warnings.push("x402 challenge contains no valid payment accepts options.");
        riskScore += 80;
      }

      if (!hasHeaderIfV2) {
        riskFlags.push({
          code: "MISSING_PAYMENT_REQUIRED_HEADER",
          severity: "medium",
          detail: "x402 v2 response omits required base64 PAYMENT-REQUIRED header",
          source: "verify_endpoint",
        });
        warnings.push("x402 v2 challenge missing PAYMENT-REQUIRED header.");
        riskScore += 25;
      }

      if (x.x402_version === 2 && !x.bazaar_extension.present) {
        riskFlags.push({
          code: "MISSING_BAZAAR_SCHEMA",
          severity: "low",
          detail: "x402 v2 response omits extensions.bazaar discovery metadata",
          source: "verify_endpoint",
        });
        warnings.push("x402 v2 challenge omits extensions.bazaar schema.");
        riskScore += 12;
      } else if (x.bazaar_extension.schema_valid === false) {
        riskFlags.push({
          code: "INVALID_BAZAAR_SCHEMA",
          severity: "medium",
          detail: `Bazaar schema validation failed: ${x.bazaar_extension.validation_errors.join("; ")}`,
          source: "verify_endpoint",
        });
        warnings.push("Bazaar schema validation failed.");
        riskScore += 25;
      }

      if (x.payai_host_policy.ephemeral_host_warning) {
        riskFlags.push({
          code: "EPHEMERAL_TUNNEL_HOST",
          severity: "medium",
          detail: "Endpoint runs on an ephemeral tunnel host rejected by PayAI Bazaar indexing",
          source: "verify_endpoint",
        });
        warnings.push("Endpoint runs on an ephemeral tunnel domain.");
        riskScore += 20;
      }

      for (const acc of x.accepts) {
        if (acc.payTo && isValidWalletAddress(acc.payTo)) {
          const k = acc.payTo.toLowerCase();
          if (!payToMap.has(k)) {
            payToMap.set(k, {
              address: acc.payTo,
              role: "x402_pay_to",
              network: acc.network,
            });
          }
        }
        if (acc.feePayer && isValidWalletAddress(acc.feePayer)) {
          const k = acc.feePayer.toLowerCase();
          if (!payToMap.has(k)) {
            payToMap.set(k, {
              address: acc.feePayer,
              role: "x402_fee_payer",
              network: acc.network,
            });
          }
        }
      }
    }
  }

  const payToScreening = Array.from(payToMap.values()).map((item) => {
    const screening = screenOfacAddress(item.address);
    if (screening.hit) {
      riskFlags.push({
        code: "OFAC_SANCTIONED_ADDRESS",
        severity: "critical",
        detail: `${item.role} address '${item.address}' matches US Treasury OFAC SDN list`,
        source: "ofac_sdn",
      });
      warnings.push(`OFAC SDN hit on ${item.role} address ${item.address}.`);
      riskScore += 100;
    }
    return {
      address: item.address,
      role: item.role,
      network: item.network,
      sanctions: screening,
    };
  });

  const sanctionsHit =
    Boolean(domainScreening?.hit) || payToScreening.some((entry) => entry.sanctions.hit);

  const clampedScore = Math.min(100, riskScore);
  const hasCritical = riskFlags.some((f) => f.severity === "critical");
  const hasMediumOrHigh = riskFlags.some((f) => f.severity === "medium" || f.severity === "high");

  let verdict: PreflightVerdict = "PASS";
  if (sanctionsHit || hasCritical || clampedScore >= 70) {
    verdict = "BLOCK";
  } else if (hasMediumOrHigh || clampedScore >= 20) {
    verdict = "CAUTION";
  }

  const safeToPay = verdict === "PASS";
  const payToAddresses = payToScreening
    .filter((p) => p.role !== "x402_fee_payer")
    .map((p) => p.address);

  let summary: string;
  if (verdict === "BLOCK") {
    const topReason = riskFlags.find((f) => f.severity === "critical")?.detail || warnings[0] || "Critical preflight risk detected";
    summary = `BLOCK: Do not pay — ${topReason}.`;
  } else if (verdict === "CAUTION") {
    const topReason = riskFlags[0]?.detail || warnings[0] || "Non-critical preflight warnings present";
    summary = `CAUTION: Proceed only with explicit guardrails — ${topReason}.`;
  } else if (endpointCheck && endpointCheck.x402?.detected) {
    summary = `PASS: HTTPS/TLS valid, x402 v${endpointCheck.x402.x402_version ?? 2} challenge & Bazaar schema clean, and ${payToAddresses.length} screened address(es) clear of US Treasury OFAC SDN.`;
  } else if (endpointCheck) {
    summary = `PASS: HTTPS/TLS valid (HTTP ${endpointCheck.http_status}), domain and ${payToAddresses.length} address(es) clear of US Treasury OFAC SDN.`;
  } else {
    summary = `PASS: Wallet ${targetWallet} is clear of US Treasury OFAC SDN sanctions lists.`;
  }

  const resultPayload: PreflightResult = {
    ok: true,
    verdict,
    safe_to_pay: safeToPay,
    summary,
    risk_score: clampedScore,
    sanctions_hit: sanctionsHit,
    x402_valid: x402Valid,
    requested_url: targetUrl || null,
    requested_wallet: targetWallet || null,
    pay_to_addresses: payToAddresses,
    pay_to_screening: payToScreening,
    domain_screening: domainScreening,
    risk_flags: riskFlags,
    warnings,
    endpoint_check: endpointCheck
      ? {
          final_url: endpointCheck.final_url,
          http_status: endpointCheck.http_status,
          ttfb_ms: endpointCheck.ttfb_ms,
          tls: endpointCheck.tls,
          protocols_detected: endpointCheck.protocols_detected,
          discovery: endpointCheck.discovery,
          x402: endpointCheck.x402,
        }
      : null,
    checked_at: new Date().toISOString(),
    cached: false,
    latency_ms: Math.max(1, Math.round(performance.now() - t0)),
  };

  setCachedPreflight(cacheKey, resultPayload);
  return resultPayload;
}
