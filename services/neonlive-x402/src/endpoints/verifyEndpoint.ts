import { validateDiscoveryExtension } from "@x402/extensions/bazaar";
import { sanitizeQueryScalar } from "../config.js";
import {
  assertSafePublicUrl,
  inspectHttpsCertificate,
  safeFetchWithRedirects,
} from "../ssrf.js";
import { InputValidationError } from "./tokenRisk.js";

const EPHEMERAL_TUNNEL_SUFFIXES = [
  ".trycloudflare.com",
  ".ngrok-free.app",
  ".ngrok.io",
  ".loca.lt",
  ".serveo.net",
  ".replit.dev",
];

function tryDecodeBase64Json(b64: string): unknown | null {
  try {
    const raw = Buffer.from(b64.trim(), "base64").toString("utf8");
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

function tryParseJson(text: string): unknown | null {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

interface ParsedX402Requirement {
  scheme: string | null;
  network: string | null;
  asset: string | null;
  amount: string | null;
  payTo: string | null;
  maxTimeoutSeconds: number | null;
  feePayer: string | null;
}

export async function verifyAgentEndpoint(rawUrl?: string) {
  const targetUrl = sanitizeQueryScalar(rawUrl);
  if (!targetUrl) {
    throw new InputValidationError("missing_url", "Query parameter 'url' is required");
  }

  const initialResolution = await assertSafePublicUrl(targetUrl);

  const [tlsResult, mainProbe] = await Promise.all([
    inspectHttpsCertificate(targetUrl, 5000),
    safeFetchWithRedirects(targetUrl, {
      method: "GET",
      maxRedirects: 5,
      timeoutMs: 10000,
      maxBytes: 262144,
      headers: {
        Accept: "application/json, application/nostr+json, text/plain;q=0.9, */*;q=0.8",
      },
    }),
  ]);

  const finalParsed = new URL(mainProbe.finalUrl);
  const origin = finalParsed.origin;

  // Probe companion agent discovery files on the target origin in parallel
  const [llmsProbe, wellKnownX402, wellKnownAgent, wellKnownNostr] = await Promise.allSettled([
    safeFetchWithRedirects(`${origin}/llms.txt`, {
      maxRedirects: 2,
      timeoutMs: 3500,
      maxBytes: 16384,
      headers: { Accept: "text/plain, text/markdown" },
    }),
    safeFetchWithRedirects(`${origin}/.well-known/x402.json`, {
      maxRedirects: 2,
      timeoutMs: 3500,
      maxBytes: 32768,
      headers: { Accept: "application/json" },
    }),
    safeFetchWithRedirects(`${origin}/.well-known/agent.json`, {
      maxRedirects: 2,
      timeoutMs: 3500,
      maxBytes: 32768,
      headers: { Accept: "application/json" },
    }),
    safeFetchWithRedirects(`${origin}/.well-known/nostr.json`, {
      maxRedirects: 2,
      timeoutMs: 3500,
      maxBytes: 16384,
      headers: { Accept: "application/json" },
    }),
  ]);

  const warnings: string[] = [];

  if (initialResolution.url.protocol !== "https:") {
    warnings.push("Endpoint uses plaintext HTTP instead of HTTPS.");
  } else if (!tlsResult.valid) {
    warnings.push(
      `TLS certificate validation warning: ${tlsResult.authorization_error || "untrusted_or_expired"}`
    );
  } else if (tlsResult.days_remaining !== null && tlsResult.days_remaining < 14) {
    warnings.push(`TLS certificate expires soon (${tlsResult.days_remaining} days remaining).`);
  }

  if (mainProbe.ttfbMs > 2500) {
    warnings.push(`High TTFB latency (${mainProbe.ttfbMs} ms > 2500 ms threshold).`);
  }

  const llmsPresent =
    llmsProbe.status === "fulfilled" &&
    llmsProbe.value.status === 200 &&
    llmsProbe.value.bodyBytes.byteLength > 0 &&
    !Buffer.from(llmsProbe.value.bodyBytes)
      .toString("utf8")
      .trim()
      .toLowerCase()
      .startsWith("<!doctype html");

  if (!llmsPresent) {
    warnings.push("No valid /llms.txt directory detected on origin.");
  }

  const bodyUtf8 = Buffer.from(mainProbe.bodyBytes).toString("utf8");
  const bodyJson = tryParseJson(bodyUtf8) as Record<string, unknown> | null;

  // Parse x402 challenge if HTTP 402 or PAYMENT-REQUIRED header present
  const paymentRequiredHeader = mainProbe.headers["payment-required"] || null;
  const decodedHeaderObj = paymentRequiredHeader
    ? (tryDecodeBase64Json(paymentRequiredHeader) as Record<string, unknown> | null)
    : null;

  const isX402 = mainProbe.status === 402 || Boolean(decodedHeaderObj);
  const x402SourceObj = (decodedHeaderObj || (mainProbe.status === 402 ? bodyJson : null)) as
    | Record<string, unknown>
    | null;

  let x402Report: {
    detected: boolean;
    x402_version: number | null;
    has_payment_required_header: boolean;
    has_json_body: boolean;
    resource_url: string | null;
    service_name: string | null;
    accepts: ParsedX402Requirement[];
    bazaar_extension: {
      present: boolean;
      schema_valid: boolean | null;
      validation_errors: string[];
    };
    payai_host_policy: {
      bazaar_indexable_host: boolean;
      ephemeral_host_warning: boolean;
    };
  } | null = null;

  if (isX402) {
    const version =
      typeof x402SourceObj?.x402Version === "number" ? x402SourceObj.x402Version : null;
    const rawAccepts = Array.isArray(x402SourceObj?.accepts)
      ? (x402SourceObj?.accepts as Array<Record<string, unknown>>)
      : [];

    const parsedAccepts: ParsedX402Requirement[] = rawAccepts.map((a) => {
      const extra = (a.extra as Record<string, unknown> | undefined) || undefined;
      return {
        scheme: typeof a.scheme === "string" ? a.scheme : null,
        network: typeof a.network === "string" ? a.network : null,
        asset: typeof a.asset === "string" ? a.asset : null,
        amount:
          typeof a.amount === "string"
            ? a.amount
            : typeof a.maxAmountRequired === "string"
            ? a.maxAmountRequired
            : null,
        payTo: typeof a.payTo === "string" ? a.payTo : null,
        maxTimeoutSeconds:
          typeof a.maxTimeoutSeconds === "number" ? a.maxTimeoutSeconds : null,
        feePayer: typeof extra?.feePayer === "string" ? extra.feePayer : null,
      };
    });

    if (version === 2 && !paymentRequiredHeader) {
      warnings.push(
        "HTTP 402 response declares x402Version=2 in JSON body but omits required base64 PAYMENT-REQUIRED header."
      );
    }
    if (parsedAccepts.length === 0) {
      warnings.push("HTTP 402 response has an empty or unparseable 'accepts' payment requirements array.");
    }

    const resourceObj = x402SourceObj?.resource as Record<string, unknown> | string | undefined;
    const resourceUrl =
      typeof resourceObj === "string"
        ? resourceObj
        : typeof resourceObj?.url === "string"
        ? resourceObj.url
        : null;
    const serviceName =
      typeof resourceObj === "object" && typeof resourceObj?.serviceName === "string"
        ? resourceObj.serviceName
        : null;

    const extensionsObj = x402SourceObj?.extensions as Record<string, unknown> | undefined;
    const bazaarObj = extensionsObj?.bazaar;
    let bazaarSchemaValid: boolean | null = null;
    let bazaarErrors: string[] = [];
    if (bazaarObj && typeof bazaarObj === "object") {
      const v = validateDiscoveryExtension(bazaarObj as Parameters<typeof validateDiscoveryExtension>[0]);
      bazaarSchemaValid = v.valid;
      bazaarErrors = v.errors || [];
      if (!v.valid) {
        warnings.push(`Bazaar discovery extension failed schema validation: ${bazaarErrors.join("; ")}`);
      }
    } else if (version === 2) {
      warnings.push("x402 v2 response omits extensions.bazaar; PayAI Bazaar will not auto-index it.");
    }

    const hostLower = finalParsed.hostname.toLowerCase();
    const isEphemeral = EPHEMERAL_TUNNEL_SUFFIXES.some((s) => hostLower.endsWith(s));
    if (isEphemeral) {
      warnings.push(
        `Host '${hostLower}' uses an ephemeral preview/tunnel domain; PayAI Bazaar rejects ephemeral hosts with 'resource_host_ephemeral' even though direct x402 payments still settle.`
      );
    }

    x402Report = {
      detected: true,
      x402_version: version,
      has_payment_required_header: Boolean(paymentRequiredHeader),
      has_json_body: Boolean(bodyJson),
      resource_url: resourceUrl,
      service_name: serviceName,
      accepts: parsedAccepts,
      bazaar_extension: {
        present: Boolean(bazaarObj),
        schema_valid: bazaarSchemaValid,
        validation_errors: bazaarErrors,
      },
      payai_host_policy: {
        bazaar_indexable_host: !isEphemeral && finalParsed.protocol === "https:",
        ephemeral_host_warning: isEphemeral,
      },
    };
  }

  // Detect MCP / A2A / Nostr NIP-05 & NIP-11
  const mcpDetected =
    Boolean(mainProbe.headers["mcp-session-id"]) ||
    (mainProbe.headers["content-type"] || "").includes("text/event-stream") ||
    Boolean(bodyJson && (bodyJson.jsonrpc === "2.0" || bodyJson.mcpVersion || bodyJson.protocolVersion));

  let a2aCardPresent = false;
  if (wellKnownAgent.status === "fulfilled" && wellKnownAgent.value.status === 200) {
    const parsedA2a = tryParseJson(Buffer.from(wellKnownAgent.value.bodyBytes).toString("utf8"));
    a2aCardPresent = Boolean(parsedA2a && typeof parsedA2a === "object");
  }

  let nostrNip05Names: string[] = [];
  if (wellKnownNostr.status === "fulfilled" && wellKnownNostr.value.status === 200) {
    const parsedNip05 = tryParseJson(
      Buffer.from(wellKnownNostr.value.bodyBytes).toString("utf8")
    ) as { names?: Record<string, string> } | null;
    if (parsedNip05?.names && typeof parsedNip05.names === "object") {
      nostrNip05Names = Object.keys(parsedNip05.names).slice(0, 25);
    }
  }
  if (
    finalParsed.pathname === "/.well-known/nostr.json" &&
    bodyJson &&
    typeof bodyJson.names === "object" &&
    bodyJson.names !== null
  ) {
    nostrNip05Names = Object.keys(bodyJson.names as Record<string, unknown>).slice(0, 25);
  }

  const nostrNip11Detected = Boolean(
    bodyJson &&
      typeof bodyJson.supported_nips !== "undefined" &&
      Array.isArray(bodyJson.supported_nips)
  );

  const wellKnownX402Present =
    wellKnownX402.status === "fulfilled" &&
    wellKnownX402.value.status === 200 &&
    Boolean(tryParseJson(Buffer.from(wellKnownX402.value.bodyBytes).toString("utf8")));

  const detectedProtocols: string[] = [];
  if (isX402 || wellKnownX402Present) detectedProtocols.push("x402");
  if (mcpDetected) detectedProtocols.push("mcp");
  if (a2aCardPresent) detectedProtocols.push("a2a");
  if (nostrNip05Names.length > 0) detectedProtocols.push("nostr-nip05");
  if (nostrNip11Detected) detectedProtocols.push("nostr-nip11");
  if (llmsPresent) detectedProtocols.push("llms-txt");

  return {
    ok: true,
    requested_url: targetUrl,
    final_url: mainProbe.finalUrl,
    http_status: mainProbe.status,
    content_type: mainProbe.headers["content-type"] || null,
    ttfb_ms: mainProbe.ttfbMs,
    total_ms: mainProbe.totalMs,
    redirect_chain: mainProbe.redirectChain,
    resolved_ips: mainProbe.resolvedIps,
    tls: tlsResult,
    protocols_detected: detectedProtocols,
    discovery: {
      llms_txt_present: llmsPresent,
      well_known_x402_present: wellKnownX402Present,
      a2a_agent_card_present: a2aCardPresent,
      nostr_nip05_names: nostrNip05Names,
      nostr_nip11_relay: nostrNip11Detected,
      cors_allow_origin: mainProbe.headers["access-control-allow-origin"] || null,
    },
    x402: x402Report,
    warnings,
    verified_at: new Date().toISOString(),
  };
}
