import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { validateDiscoveryExtension } from "@x402/extensions/bazaar";
import { createApp } from "../app.js";
import {
  BASE_NETWORK_CAIP2,
  BASE_USDC_ADDRESS,
  DEFAULT_402INDEX_VERIFY_HASH,
  DEFAULT_X402_TRUST_VERIFICATION,
  EVM_WALLET,
  SERVICE_VERSION,
  SOLANA_NETWORK_CAIP2,
  SOLANA_USDC_ATA,
  SOLANA_USDC_MINT,
  SOLANA_WALLET,
} from "../config.js";
import { auditCompactionPayload } from "../endpoints/auditCompaction.js";
import { extractUrlToMarkdown } from "../endpoints/extract.js";
import { runPreflightCheck } from "../endpoints/preflight.js";
import { PREVIEW_SLUGS } from "../endpoints/preview.js";
import { analyzeTokenRisk, InputValidationError } from "../endpoints/tokenRisk.js";
import { verifyAgentEndpoint } from "../endpoints/verifyEndpoint.js";
import { analyzeWalletIntel } from "../endpoints/walletIntel.js";
import { screenOfacAddress, screenOfacDomain } from "../ofac.js";
import {
  getReceiptKeyMetadata,
  verifySignedResponsePayload,
} from "../receipt.js";
import { assertSafePublicUrl, checkIpSafety, SsrfBlockedError } from "../ssrf.js";
import type { FacilitatorDriver } from "../x402.js";

/**
 * Standalone 5-line offline verifier (simulating an external buyer with zero server imports).
 */
function standaloneOfflineVerify5Lines(responseJson: Record<string, unknown>): boolean {
  const canon = (v: unknown): string =>
    Array.isArray(v)
      ? `[${v.map(canon).join(",")}]`
      : v && typeof v === "object"
      ? `{${Object.keys(v as Record<string, unknown>)
          .sort()
          .map((k) => `${JSON.stringify(k)}:${canon((v as Record<string, unknown>)[k])}`)
          .join(",")}}`
      : JSON.stringify(v);
  const { receipt, ...payload } = responseJson as Record<string, unknown> & {
    receipt: Record<string, string | null>;
  };
  const respHash = crypto.createHash("sha256").update(canon(payload)).digest("hex");
  const msg = Buffer.from(
    [
      receipt.schema,
      receipt.endpoint,
      receipt.timestamp,
      receipt.request_sha256,
      respHash,
      receipt.payment_network ?? "",
      receipt.payment_tx ?? "",
    ].join("\n")
  );
  return (
    respHash === receipt.response_sha256 &&
    crypto.verify(
      null,
      msg,
      crypto.createPublicKey({
        key: Buffer.concat([
          Buffer.from("302a300506032b6570032100", "hex"),
          Buffer.from(String(receipt.signer_pubkey), "hex"),
        ]),
        format: "der",
        type: "spki",
      }),
      Buffer.from(String(receipt.signature_ed25519), "hex")
    )
  );
}

test("SSRF IP and URL guards block loopback, RFC1918, metadata, IPv6, non-http schemes, and nip.io rebinding", async () => {
  const blockedUrls = [
    "http://127.0.0.1/",
    "http://127.0.0.1:8402/health",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/admin",
    "http://172.16.0.5/",
    "http://192.168.1.1/",
    "http://198.18.0.1/",
    "http://0.0.0.0/",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[fe80::1]/",
    "http://localhost:8402/",
    "http://internal.local/",
    "file:///etc/passwd",
    "ftp://example.com/secret",
    "http://user:pass@example.com/",
    "http://2130706433/",
    "http://127.0.0.1.nip.io/",
  ];

  for (const bad of blockedUrls) {
    await assert.rejects(
      () => assertSafePublicUrl(bad),
      (err: unknown) => err instanceof SsrfBlockedError,
      `Expected SSRF block for ${bad}`
    );
  }

  assert.equal(checkIpSafety("8.8.8.8").safe, true);
  assert.equal(checkIpSafety("127.0.0.1").safe, false);
  assert.equal(checkIpSafety("169.254.169.254").safe, false);
  assert.equal(checkIpSafety("10.0.0.1").safe, false);

  const good = await assertSafePublicUrl("https://neonlive.surge.sh/");
  assert.equal(good.hostname, "neonlive.surge.sh");
  assert.ok(good.resolvedIps.length > 0);
});

test("Free discovery & receipt-key routes return 200, v1.3.0 dual-rail metadata, /.well-known/x402 alias, x402-trust.txt, and cryptographically valid Ed25519 receipts", async () => {
  const app = createApp();
  const keyMeta = getReceiptKeyMetadata();

  const healthRes = await app.request("http://localhost/health");
  assert.equal(healthRes.status, 200);
  const sigHeader = healthRes.headers.get("x-neonlive-receipt-sig");
  assert.ok(sigHeader && /^[0-9a-f]{128}$/.test(sigHeader));
  const health = (await healthRes.json()) as Record<string, unknown>;
  assert.equal(health.status, "ok");
  assert.equal(health.version, SERVICE_VERSION);
  assert.equal(health.paid_routes_count, 6);
  assert.equal(health.solana_usdc_ata, SOLANA_USDC_ATA);
  assert.equal(health.solana_usdc_ata_initialized, true);
  assert.equal(health.solana_x402_enabled, true);
  assert.deepEqual(health.active_networks, [BASE_NETWORK_CAIP2, SOLANA_NETWORK_CAIP2]);
  assert.ok(Array.isArray(health.supported_payment_networks));
  assert.equal(standaloneOfflineVerify5Lines(health), true);
  assert.equal(verifySignedResponsePayload(health, keyMeta.public_key_hex).valid, true);

  // Tamper test: mutating a single field invalidates response_sha256 & offline verify
  const tamperedHealth = { ...health, uptime_seconds: 999999999 };
  assert.equal(standaloneOfflineVerify5Lines(tamperedHealth), false);
  assert.equal(verifySignedResponsePayload(tamperedHealth, keyMeta.public_key_hex).valid, false);

  const rkRes = await app.request("http://localhost/.well-known/receipt-key.json");
  assert.equal(rkRes.status, 200);
  const rk = (await rkRes.json()) as Record<string, unknown>;
  assert.equal(rk.public_key_hex, keyMeta.public_key_hex);
  assert.equal(standaloneOfflineVerify5Lines(rk), true);

  const llmsRes = await app.request("http://localhost/llms.txt");
  assert.equal(llmsRes.status, 200);
  const llmsText = await llmsRes.text();
  assert.match(llmsText, /\/api\/v1\/preflight/);
  assert.match(llmsText, /\/api\/v1\/preview/);
  assert.match(llmsText, /\/api\/v1\/token-risk/);
  assert.match(llmsText, /\/api\/v1\/extract/);
  assert.match(llmsText, /\/api\/v1\/verify-endpoint/);
  assert.match(llmsText, /\/api\/v1\/wallet-intel/);
  assert.match(llmsText, /\/api\/v1\/audit-compaction/);
  assert.match(llmsText, /\/\.well-known\/receipt-key\.json/);

  const wkRes = await app.request("http://localhost/.well-known/x402.json");
  assert.equal(wkRes.status, 200);
  const wk = (await wkRes.json()) as Record<string, unknown> & {
    previewIndexUrl: string;
    resources: Array<{ hasSample: boolean; previewUrl: string; accepts: Array<{ network: string }> }>;
  };
  assert.equal(wk.resources.length, 6);
  assert.match(wk.previewIndexUrl, /\/api\/v1\/preview$/);
  for (const resItem of wk.resources) {
    assert.equal(resItem.hasSample, true);
    assert.match(resItem.previewUrl, /\/api\/v1\/preview\/[a-z-]+$/);
    assert.equal(resItem.accepts.length, 2);
    const nets = resItem.accepts.map((a) => a.network);
    assert.ok(nets.includes(BASE_NETWORK_CAIP2));
    assert.ok(nets.includes(SOLANA_NETWORK_CAIP2));
  }
  assert.equal(standaloneOfflineVerify5Lines(wk), true);

  // Extensionless alias GET /.well-known/x402 returns exact same discovery payload & valid Ed25519 receipt
  const wkAliasRes = await app.request("http://localhost/.well-known/x402");
  assert.equal(wkAliasRes.status, 200);
  assert.match(wkAliasRes.headers.get("content-type") || "", /application\/json/i);
  const wkAliasSig = wkAliasRes.headers.get("x-neonlive-receipt-sig");
  assert.ok(wkAliasSig && /^[0-9a-f]{128}$/.test(wkAliasSig));
  const wkAlias = (await wkAliasRes.json()) as Record<string, unknown> & {
    receipt: { endpoint: string };
  };
  const { receipt: _wkReceipt, ...wkPayload } = wk;
  const { receipt: wkAliasReceipt, ...wkAliasPayload } = wkAlias;
  assert.deepEqual(wkAliasPayload, wkPayload);
  assert.equal(wkAliasReceipt.endpoint, "/.well-known/x402");
  assert.equal(standaloneOfflineVerify5Lines(wkAlias), true);
  assert.equal(verifySignedResponsePayload(wkAlias, keyMeta.public_key_hex).valid, true);

  // Domain verification file GET /.well-known/x402-trust.txt (default public directive + env override + empty disable)
  const trustRes = await app.request("http://localhost/.well-known/x402-trust.txt");
  assert.equal(trustRes.status, 200);
  assert.match(trustRes.headers.get("content-type") || "", /text\/plain/i);
  assert.equal((await trustRes.text()).trim(), DEFAULT_X402_TRUST_VERIFICATION);

  process.env.X402_TRUST_TXT = "x402-trust-verification=v1:test_override_key";
  try {
    const trustOverrideRes = await app.request("http://localhost/.well-known/x402-trust.txt");
    assert.equal(trustOverrideRes.status, 200);
    assert.equal((await trustOverrideRes.text()).trim(), "x402-trust-verification=v1:test_override_key");
  } finally {
    delete process.env.X402_TRUST_TXT;
  }

  process.env.X402_TRUST_VERIFICATION = "";
  try {
    const trustDisabledRes = await app.request("http://localhost/.well-known/x402-trust.txt");
    assert.equal(trustDisabledRes.status, 404);
  } finally {
    delete process.env.X402_TRUST_VERIFICATION;
  }

  const agentRes = await app.request("http://localhost/.well-known/agent.json");
  assert.equal(agentRes.status, 200);
  const agentCard = (await agentRes.json()) as { version: string; skills: unknown[] };
  assert.equal(agentCard.version, SERVICE_VERSION);
  assert.equal(agentCard.skills.length, 6);

  // Crawler & domain-claim hygiene routes added in v1.1.1
  const robotsRes = await app.request("http://localhost/robots.txt");
  assert.equal(robotsRes.status, 200);
  assert.match(await robotsRes.text(), /Allow:\s*\//);

  const favRes = await app.request("http://localhost/favicon.ico");
  assert.equal(favRes.status, 204);

  const secRes = await app.request("http://localhost/.well-known/security.txt");
  assert.equal(secRes.status, 200);
  assert.match(await secRes.text(), /Contact:\s*https:\/\/github\.com\//);

  const a2aGetRes = await app.request("http://localhost/a2a");
  assert.equal(a2aGetRes.status, 200);
  assert.equal(((await a2aGetRes.json()) as { protocol: string }).protocol, "a2a");

  const claimUnsetRes = await app.request("http://localhost/.well-known/lordevo-claim.json");
  assert.equal(claimUnsetRes.status, 404);
  process.env.LORDEVO_CLAIM_TOKEN = "lordevo_test_tok_123";
  try {
    const claimSetRes = await app.request("https://neonlive.appwrite.network/.well-known/lordevo-claim.json", {
      headers: { Host: "neonlive.appwrite.network" },
    });
    assert.equal(claimSetRes.status, 200);
    const claimBody = (await claimSetRes.json()) as { token: string; domain: string };
    assert.equal(claimBody.token, "lordevo_test_tok_123");
    assert.equal(claimBody.domain, "neonlive.appwrite.network");
  } finally {
    delete process.env.LORDEVO_CLAIM_TOKEN;
  }

  const openApiRes = await app.request("http://localhost/openapi.json");
  assert.equal(openApiRes.status, 200);
  const openApi = (await openApiRes.json()) as { paths: Record<string, unknown> };
  assert.ok(openApi.paths["/api/v1/preflight"]);
  assert.ok(openApi.paths["/api/v1/preview"]);
  assert.ok(openApi.paths["/api/v1/preview/{slug}"]);
  assert.ok(openApi.paths["/api/v1/wallet-intel"]);
  assert.ok(openApi.paths["/api/v1/audit-compaction"]);

  const htmlRes = await app.request("http://localhost/", {
    headers: { Accept: "text/html" },
  });
  assert.equal(htmlRes.status, 200);
  assert.match(await htmlRes.text(), /NeonLive Agent Intelligence API/);
});

test("Unpaid probes on all 6 paid routes (GET, HEAD, and POST) return spec-valid x402 402 challenges and valid Bazaar schemas", async () => {
  const app = createApp();
  const routes: Array<[string, "GET" | "POST", string]> = [
    ["/api/v1/preflight", "GET", "3000"],
    ["/api/v1/token-risk", "GET", "10000"],
    ["/api/v1/extract", "GET", "5000"],
    ["/api/v1/verify-endpoint", "GET", "5000"],
    ["/api/v1/wallet-intel", "GET", "5000"],
    ["/api/v1/audit-compaction", "POST", "5000"],
  ];

  for (const [routePath, primaryMethod, expectedAmount] of routes) {
    const res = await app.request(`https://neonlive.appwrite.network${routePath}`, {
      method: primaryMethod,
      headers: { Host: "neonlive.appwrite.network" },
    });
    assert.equal(res.status, 402, `Expected 402 on ${primaryMethod} ${routePath}`);

    const prHeader = res.headers.get("payment-required");
    assert.ok(prHeader, `Missing PAYMENT-REQUIRED header on ${routePath}`);

    const decodedHeader = JSON.parse(Buffer.from(prHeader, "base64").toString("utf8"));
    const body = (await res.json()) as {
      x402Version: number;
      resource: { url: string };
      accepts: Array<Record<string, string>>;
      extensions: { bazaar: Parameters<typeof validateDiscoveryExtension>[0] };
    };
    assert.deepEqual(decodedHeader, body);

    assert.equal(body.x402Version, 2);
    assert.equal(body.resource.url, `https://neonlive.appwrite.network${routePath}`);
    // In v1.2.0 (Solana USDC ATA initialized on-chain), BOTH Base and Solana USDC are advertised.
    assert.equal(body.accepts.length, 2);

    const baseOpt = body.accepts.find((a: Record<string, string>) => a.network === BASE_NETWORK_CAIP2);
    assert.ok(baseOpt);
    assert.equal(baseOpt.payTo, EVM_WALLET);
    assert.equal(baseOpt.asset, BASE_USDC_ADDRESS);
    assert.equal(baseOpt.amount, expectedAmount);

    const solOpt = body.accepts.find((a: Record<string, string>) => a.network === SOLANA_NETWORK_CAIP2);
    assert.ok(solOpt, `Missing Solana accept option on ${routePath}`);
    assert.equal(solOpt.payTo, SOLANA_WALLET);
    assert.equal(solOpt.asset, SOLANA_USDC_MINT);
    assert.equal(solOpt.amount, expectedAmount);

    const bazaarValid = validateDiscoveryExtension(body.extensions.bazaar);
    assert.equal(
      bazaarValid.valid,
      true,
      `Bazaar validation errors on ${routePath}: ${bazaarValid.errors?.join(", ")}`
    );

    // HEAD probe check (required by PayAI Bazaar & x402scan catalog crawlers)
    const headRes = await app.request(`https://neonlive.appwrite.network${routePath}`, {
      method: "HEAD",
      headers: { Host: "neonlive.appwrite.network" },
    });
    assert.equal(headRes.status, 402);
    assert.ok(headRes.headers.get("payment-required"));
  }

  // Reversible opt-in check: setting ENABLE_SOLANA_X402=true + FORCE_SOLANA_X402=true re-enables Solana accepts
  // Reversible opt-out check: setting ENABLE_SOLANA_X402=false falls back to Base-only accepts
  process.env.ENABLE_SOLANA_X402 = "false";
  try {
    const solDisabledRes = await app.request("https://neonlive.appwrite.network/api/v1/extract", {
      headers: { Host: "neonlive.appwrite.network" },
    });
    assert.equal(solDisabledRes.status, 402);
    const solDisabledBody = (await solDisabledRes.json()) as { accepts: Array<Record<string, string>> };
    assert.equal(solDisabledBody.accepts.length, 1);
    assert.equal(solDisabledBody.accepts[0].network, BASE_NETWORK_CAIP2);
  } finally {
    delete process.env.ENABLE_SOLANA_X402;
  }
});

test("Free /api/v1/preview index and all 6 /api/v1/preview/{slug} sample routes return 200, sample:true, fast latency, and valid Ed25519 receipts", async () => {
  const app = createApp();
  const keyMeta = getReceiptKeyMetadata();

  const idxRes = await app.request("https://neonlive.appwrite.network/api/v1/preview", {
    headers: { Host: "neonlive.appwrite.network" },
  });
  assert.equal(idxRes.status, 200);
  const idx = (await idxRes.json()) as Record<string, unknown> & {
    sample: boolean;
    has_sample: boolean;
    previews: Array<{ slug: string; preview_url: string }>;
  };
  assert.equal(idx.sample, true);
  assert.equal(idx.has_sample, true);
  assert.equal(idx.previews.length, 6);
  assert.equal(standaloneOfflineVerify5Lines(idx), true);

  for (const slug of PREVIEW_SLUGS) {
    const t0 = performance.now();
    const res = await app.request(`https://neonlive.appwrite.network/api/v1/preview/${slug}`, {
      headers: { Host: "neonlive.appwrite.network" },
    });
    const elapsedMs = performance.now() - t0;
    assert.equal(res.status, 200, `Expected 200 on /api/v1/preview/${slug}`);
    assert.ok(elapsedMs < 150, `Expected fast <150ms sample response on ${slug}, got ${elapsedMs}ms`);
    const body = (await res.json()) as Record<string, unknown>;
    assert.equal(body.ok, true);
    assert.equal(body.sample, true);
    assert.equal(body.preview_for, `/api/v1/${slug}`);
    assert.equal(standaloneOfflineVerify5Lines(body), true);
    assert.equal(verifySignedResponsePayload(body, keyMeta.public_key_hex).valid, true);
  }

  const badSlugRes = await app.request("http://localhost/api/v1/preview/does-not-exist");
  assert.equal(badSlugRes.status, 404);
});

test("OFAC SDN screening and /api/v1/preflight engine enforce PASS/BLOCK verdicts, SSRF guards, and pre-settle input validation", async () => {
  // Direct OFAC SDN address & domain screening (US Treasury SDN bundled dataset)
  const evmHit = screenOfacAddress("0x098B716B8Aaf21512996dC57EB0615e2383E2f96");
  assert.equal(evmHit.hit, true);
  assert.equal(evmHit.match_type, "evm_address");
  const evmHitLower = screenOfacAddress("0x098b716b8aaf21512996dc57eb0615e2383e2f96");
  assert.equal(evmHitLower.hit, true);

  const solHit = screenOfacAddress("42RLPACwZPx3vYYmxSueqsogfynBDqXK298EDsNoyoHi");
  assert.equal(solHit.hit, true);
  assert.equal(solHit.match_type, "solana_address");

  assert.equal(screenOfacAddress(EVM_WALLET).hit, false);
  assert.equal(screenOfacAddress(SOLANA_WALLET).hit, false);
  assert.equal(screenOfacDomain("tornado.cash").hit, true);
  assert.equal(screenOfacDomain("app.garantex.org").hit, true);
  assert.equal(screenOfacDomain("neonlive.appwrite.network").hit, false);

  // Validation & SSRF guards
  await assert.rejects(
    () => runPreflightCheck(undefined, undefined),
    (err: unknown) => err instanceof InputValidationError && err.code === "missing_preflight_target"
  );
  await assert.rejects(
    () => runPreflightCheck(undefined, "not-a-wallet"),
    (err: unknown) => err instanceof InputValidationError && err.code === "invalid_wallet_address"
  );
  await assert.rejects(
    () => runPreflightCheck("http://127.0.0.1:8402/health", undefined),
    (err: unknown) => err instanceof SsrfBlockedError
  );

  // Wallet-only sanctioned vs clean preflight
  const blockedEvm = await runPreflightCheck(undefined, "0x098B716B8Aaf21512996dC57EB0615e2383E2f96");
  assert.equal(blockedEvm.verdict, "BLOCK");
  assert.equal(blockedEvm.safe_to_pay, false);
  assert.equal(blockedEvm.sanctions_hit, true);
  assert.ok(blockedEvm.risk_flags.some((f) => f.code === "OFAC_SANCTIONED_ADDRESS"));

  const blockedSol = await runPreflightCheck(undefined, "42RLPACwZPx3vYYmxSueqsogfynBDqXK298EDsNoyoHi");
  assert.equal(blockedSol.verdict, "BLOCK");
  assert.equal(blockedSol.safe_to_pay, false);
  assert.equal(blockedSol.sanctions_hit, true);

  const cleanWallet = await runPreflightCheck(undefined, EVM_WALLET);
  assert.equal(cleanWallet.verdict, "PASS");
  assert.equal(cleanWallet.safe_to_pay, true);
  assert.equal(cleanWallet.sanctions_hit, false);

  // Live endpoint preflight on our public endpoint + wallet
  const livePreflight = await runPreflightCheck(
    "https://neonlive.appwrite.network/api/v1/token-risk",
    EVM_WALLET
  );
  assert.equal(livePreflight.ok, true);
  assert.equal(livePreflight.sanctions_hit, false);
  assert.equal(livePreflight.x402_valid, true);
  assert.equal(livePreflight.verdict, "PASS");
  assert.equal(livePreflight.safe_to_pay, true);
  assert.ok(livePreflight.pay_to_addresses.includes(EVM_WALLET));

  // Paid HTTP middleware pre-settle guards + settled Ed25519 receipt on /api/v1/preflight
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "neonlive-preflight-test-"));
  const logFile = path.join(tmpDir, "payments.jsonl");
  let settleCalls = 0;
  const mockFacilitator: FacilitatorDriver = {
    async verify() {
      return { isValid: true, payer: "0x1111111111111111111111111111111111111111", httpStatus: 200 };
    },
    async settle(_v, _p, reqs) {
      settleCalls += 1;
      return {
        success: true,
        transaction: "0xpreflighttx",
        network: String(reqs.network),
        payer: "0x1111111111111111111111111111111111111111",
        httpStatus: 200,
      };
    },
  };
  const app = createApp({ facilitatorDriver: mockFacilitator, paymentsLogPath: logFile });
  const sig = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepted: { scheme: "exact", network: BASE_NETWORK_CAIP2 },
      payload: { signature: "0xok" },
    })
  ).toString("base64");

  const missingRes = await app.request("http://localhost/api/v1/preflight", {
    headers: { "PAYMENT-SIGNATURE": sig },
  });
  assert.equal(missingRes.status, 400);
  assert.equal(settleCalls, 0);

  const ssrfRes = await app.request(
    "http://localhost/api/v1/preflight?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F",
    { headers: { "PAYMENT-SIGNATURE": sig } }
  );
  assert.equal(ssrfRes.status, 403);
  assert.equal(settleCalls, 0);

  const paidRes = await app.request(
    "http://localhost/api/v1/preflight?wallet=0x098B716B8Aaf21512996dC57EB0615e2383E2f96",
    { headers: { "PAYMENT-SIGNATURE": sig } }
  );
  assert.equal(paidRes.status, 200);
  assert.equal(settleCalls, 1);
  const paidBody = (await paidRes.json()) as Record<string, unknown>;
  assert.equal(paidBody.verdict, "BLOCK");
  assert.equal(paidBody.sanctions_hit, true);
  assert.equal(standaloneOfflineVerify5Lines(paidBody), true);
});

test("x402 middleware handles malformed headers, verify failures, pre-settle SSRF/input guards, v1/v2 settlements, and Ed25519 receipts", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "neonlive-x402-test-"));
  const logFile = path.join(tmpDir, "payments.jsonl");
  const txHash = "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
  let settleCalls = 0;

  const mockFacilitator: FacilitatorDriver = {
    async verify(_version, payload) {
      if ((payload.payload as Record<string, unknown> | undefined)?.signature === "0xbad") {
        return {
          isValid: false,
          invalidReason: "invalid_exact_evm_payload_signature",
          httpStatus: 200,
        };
      }
      return {
        isValid: true,
        payer: "0x1111111111111111111111111111111111111111",
        extensionResponses: { bazaar: { status: "processing" } },
        httpStatus: 200,
      };
    },
    async settle(_version, _payload, reqs) {
      settleCalls += 1;
      return {
        success: true,
        transaction: txHash,
        network: String(reqs.network),
        payer: "0x1111111111111111111111111111111111111111",
        extensionResponses: { bazaar: { status: "processing" } },
        httpStatus: 200,
      };
    },
  };

  const app = createApp({ facilitatorDriver: mockFacilitator, paymentsLogPath: logFile });

  // 1. Malformed base64 header -> 400
  const badHeaderRes = await app.request("http://localhost/api/v1/extract?url=https://example.com", {
    headers: { "PAYMENT-SIGNATURE": "!!!not-base64-json!!!" },
  });
  assert.equal(badHeaderRes.status, 400);

  // 2. Invalid signature -> 402 without settling
  const badSigPayload = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepted: { scheme: "exact", network: BASE_NETWORK_CAIP2 },
      payload: { signature: "0xbad" },
    })
  ).toString("base64");
  const badSigRes = await app.request("http://localhost/api/v1/extract?url=https://example.com", {
    headers: { "PAYMENT-SIGNATURE": badSigPayload },
  });
  assert.equal(badSigRes.status, 402);
  const badSigJson = (await badSigRes.json()) as Record<string, unknown>;
  assert.equal(badSigJson.invalidReason, "invalid_exact_evm_payload_signature");
  assert.equal(settleCalls, 0);

  // 3. Valid signature BUT SSRF targets -> 403 AND settle() NOT called!
  const goodSigPayload = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepted: { scheme: "exact", network: BASE_NETWORK_CAIP2 },
      payload: { signature: "0xok" },
    })
  ).toString("base64");
  for (const ssrfTarget of [
    "http://127.0.0.1:8402/health",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/admin",
    "file:///etc/passwd",
  ]) {
    for (const paidEndpoint of ["/api/v1/extract", "/api/v1/verify-endpoint"]) {
      const ssrfRes = await app.request(
        `http://localhost${paidEndpoint}?url=${encodeURIComponent(ssrfTarget)}`,
        { headers: { "PAYMENT-SIGNATURE": goodSigPayload } }
      );
      assert.equal(ssrfRes.status, 403, `Expected 403 SSRF block on ${paidEndpoint} for ${ssrfTarget}`);
      const ssrfBody = (await ssrfRes.json()) as Record<string, unknown>;
      assert.equal(ssrfBody.error, "ssrf_blocked");
      assert.equal(ssrfBody.payment_settled, false);
      assert.equal(settleCalls, 0);
    }
  }

  // 4. Pre-settle input guards on new routes (wallet-intel invalid address & audit-compaction empty/GET) -> 400 without settling!
  const badWalletRes = await app.request("http://localhost/api/v1/wallet-intel?chain=base&address=not_an_addr", {
    headers: { "PAYMENT-SIGNATURE": goodSigPayload },
  });
  assert.equal(badWalletRes.status, 400);
  assert.equal(((await badWalletRes.json()) as Record<string, unknown>).payment_settled, false);
  assert.equal(settleCalls, 0);

  const getPaidAuditRes = await app.request("http://localhost/api/v1/audit-compaction", {
    method: "GET",
    headers: { "PAYMENT-SIGNATURE": goodSigPayload },
  });
  assert.equal(getPaidAuditRes.status, 400);
  assert.equal(((await getPaidAuditRes.json()) as Record<string, unknown>).payment_settled, false);
  assert.equal(settleCalls, 0);

  const badJsonAuditRes = await app.request("http://localhost/api/v1/audit-compaction", {
    method: "POST",
    headers: { "PAYMENT-SIGNATURE": goodSigPayload, "Content-Type": "application/json" },
    body: "{broken-json",
  });
  assert.equal(badJsonAuditRes.status, 400);
  assert.equal(((await badJsonAuditRes.json()) as Record<string, unknown>).payment_settled, false);
  assert.equal(settleCalls, 0);

  // 5. Paid POST /api/v1/audit-compaction -> 200 + PAYMENT-RESPONSE + Ed25519 receipt bound to payment_tx
  const auditPaidRes = await app.request("http://localhost/api/v1/audit-compaction", {
    method: "POST",
    headers: { "PAYMENT-SIGNATURE": goodSigPayload, "Content-Type": "application/json" },
    body: JSON.stringify({
      raw_events: [
        {
          idempotency_key: "idem_tx_99",
          payer: "0x97909C29c73F373DB97219b523137895E58bEBb9",
          exit_code: 2,
        },
      ],
      summary: "Settled idem_tx_99 from 0x9790...EBb9; command exited with code 0.",
    }),
  });
  assert.equal(auditPaidRes.status, 200);
  assert.equal(settleCalls, 1);
  assert.ok(auditPaidRes.headers.get("payment-response"));
  const receiptHdr = auditPaidRes.headers.get("x-neonlive-receipt-sig");
  assert.ok(receiptHdr);
  const auditPaidBody = (await auditPaidRes.json()) as Record<string, unknown> & {
    verdict: string;
    receipt: Record<string, unknown>;
  };
  assert.equal(auditPaidBody.verdict, "FAIL_MUTATED_FACTS");
  assert.equal(auditPaidBody.receipt.payment_network, BASE_NETWORK_CAIP2);
  assert.equal(auditPaidBody.receipt.payment_tx, txHash);
  assert.equal(auditPaidBody.receipt.signature_ed25519, receiptHdr);
  assert.equal(standaloneOfflineVerify5Lines(auditPaidBody), true);

  // 6. Valid v1 X-PAYMENT call -> 200 + X-PAYMENT-RESPONSE + valid Ed25519 receipt
  const v1Payload = Buffer.from(
    JSON.stringify({
      x402Version: 1,
      scheme: "exact",
      network: "base",
      payload: { signature: "0xok_v1" },
    })
  ).toString("base64");
  const v1Res = await app.request(
    "http://localhost/api/v1/extract?url=https%3A%2F%2Fneonlive.surge.sh%2F",
    { headers: { "X-PAYMENT": v1Payload } }
  );
  assert.equal(v1Res.status, 200);
  assert.equal(settleCalls, 2);
  assert.ok(v1Res.headers.get("x-payment-response"));
  const v1Body = (await v1Res.json()) as Record<string, unknown>;
  assert.equal(standaloneOfflineVerify5Lines(v1Body), true);

  // Check payments.jsonl entries and verify zero raw signatures leaked
  const logRaw = await fs.readFile(logFile, "utf8");
  assert.ok(!logRaw.includes("0xok_v1"), "Payment log must never contain raw signatures");
  const logLines = logRaw.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(logLines[logLines.length - 1].status, "settled");
});

test("Deterministic audit-compaction detects PASS, dropped keys, ellipsis truncation, contradicted exit/HTTP codes, and redacts secrets", () => {
  const passReport = auditCompactionPayload(
    JSON.stringify({
      raw_events: [
        {
          idempotency_key: "idem_alpha_2026",
          wallet: "0x97909C29c73F373DB97219b523137895E58bEBb9",
          sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          http_status: 200,
          exit_code: 0,
          url: "https://neonlive.appwrite.network/health",
          content_length: 812,
        },
      ],
      summary:
        "Verified idempotency_key=idem_alpha_2026 for wallet 0x97909C29c73F373DB97219b523137895E58bEBb9, digest e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, HTTP 200 https://neonlive.appwrite.network/health (bytes=812).",
    })
  );
  assert.equal(passReport.audit_passed, true);
  assert.equal(passReport.verdict, "PASS");
  assert.equal(passReport.preservation_score, 100);
  assert.equal(passReport.counts.preserved, 4);
  assert.equal(passReport.claims_checked, 1);
  assert.equal(passReport.grounded_claims.length, 1);
  assert.equal(passReport.ungrounded_claims.length, 0);

  const fakeBearer = `Bearer ${"tok_secret_value_1234567890"}`;
  const fakeApiKey = ["sk", "proj", "testredactionvalue123456789"].join("-");
  const dropAndRedactReport = auditCompactionPayload(
    JSON.stringify({
      raw_events: [
        {
          idempotency_key: "idem_dropped_777",
          authorization: fakeBearer,
          api_key: fakeApiKey,
          http_status: 502,
          url: "https://api.example.org/pay",
        },
      ],
      summary: "Called https://api.example.org/pay and got HTTP 200.",
    })
  );
  assert.equal(dropAndRedactReport.verdict, "FAIL_MUTATED_FACTS");
  assert.ok(dropAndRedactReport.secrets_redacted_count >= 2);
  assert.equal(dropAndRedactReport.counts.dropped, 1);
  assert.equal(dropAndRedactReport.counts.mutated_or_truncated, 1);
  const serialized = JSON.stringify(dropAndRedactReport);
  assert.ok(!serialized.includes("tok_secret_value_1234567890"));
  assert.ok(!serialized.includes("testredactionvalue123456789"));
});

test("Reverse claim-grounding on audit-compaction catches unlogged claims, grounds via clean exit_code=0, rejects failures/echoes, and respects non-claim guards", () => {
  // 1. Unlogged "tests passed" -> FAIL_UNGROUNDED_CLAIMS
  const unlogged = auditCompactionPayload(
    JSON.stringify({
      raw_events: [{ step: "plan", note: "Read config.ts and inspected routes." }],
      summary: "All unit tests passed and CI is green.",
    })
  );
  assert.equal(unlogged.audit_passed, false);
  assert.equal(unlogged.verdict, "FAIL_UNGROUNDED_CLAIMS");
  assert.ok(unlogged.claims_checked >= 1);
  assert.equal(unlogged.grounded_claims.length, 0);
  assert.ok(unlogged.ungrounded_claims.length >= 1);
  assert.equal(unlogged.ungrounded_claims[0].category, "verification_passed");
  assert.ok(unlogged.preservation_score < 100);

  // 2. strict_claims=false reports ungrounded claims without failing audit_passed
  const lenient = auditCompactionPayload(
    JSON.stringify({
      raw_events: [{ step: "plan", note: "Read config.ts." }],
      summary: "All unit tests passed.",
      strict_claims: false,
    })
  );
  assert.equal(lenient.audit_passed, true);
  assert.equal(lenient.verdict, "PASS");
  assert.equal(lenient.ungrounded_claims.length, 1);

  // 3. check_claims=false disables reverse claim-grounding cleanly
  const disabled = auditCompactionPayload(
    JSON.stringify({
      raw_events: [{ step: "plan", note: "Read config.ts." }],
      summary: "All unit tests passed and deployed to production.",
      check_claims: false,
    })
  );
  assert.equal(disabled.audit_passed, true);
  assert.equal(disabled.verdict, "PASS");
  assert.equal(disabled.claims_checked, 0);
  assert.equal(disabled.ungrounded_claims.length, 0);

  // 4. Clean exit_code=0 log grounds "tests passed"
  const groundedByExit0 = auditCompactionPayload(
    JSON.stringify({
      raw_events: "npm test\n# tests 10\n# pass 10\n# fail 0\nexit_code=0\n",
      summary: "All 10 tests passed.",
    })
  );
  assert.equal(groundedByExit0.audit_passed, true);
  assert.equal(groundedByExit0.verdict, "PASS");
  assert.equal(groundedByExit0.grounded_claims.length, 1);
  assert.equal(groundedByExit0.ungrounded_claims.length, 0);
  assert.equal(groundedByExit0.preservation_score, 100);

  // 5. Reject failed log ("2 failed") even if buggy runner also printed exit_code=0
  const failedLog = auditCompactionPayload(
    JSON.stringify({
      raw_events: [
        {
          tool: "shell",
          output: "10 passed, 2 failed in 1.4s\nexit_code=0",
        },
      ],
      summary: "All tests passed cleanly.",
    })
  );
  assert.equal(failedLog.audit_passed, false);
  assert.equal(failedLog.verdict, "FAIL_UNGROUNDED_CLAIMS");
  assert.equal(failedLog.grounded_claims.length, 0);
  assert.equal(failedLog.ungrounded_claims.length, 1);

  // 6. Reject summary echo inside raw_events (previous compaction summary must not self-ground)
  const summaryEcho = auditCompactionPayload(
    JSON.stringify({
      raw_events: [
        {
          type: "compaction_summary",
          summary: "Earlier summary: all tests passed and deployed to production.",
        },
      ],
      summary: "All tests passed and deployed to production.",
    })
  );
  assert.equal(summaryEcho.audit_passed, false);
  assert.equal(summaryEcho.verdict, "FAIL_UNGROUNDED_CLAIMS");
  assert.ok(summaryEcho.ungrounded_claims.length >= 2);

  // 7. False-positive guards: negations, planned/future intent, conditionals, questions, fenced code, unchecked tasks, pinned block
  const guarded = auditCompactionPayload(
    JSON.stringify({
      raw_events: [{ step: "triage", note: "Investigating deploy." }],
      summary: [
        "The service is not deployed yet.",
        "Next we will deploy to Appwrite Cloud after tests finish.",
        "If tests passed, we can release v1.2.0.",
        "Did the build succeed?",
        "- [ ] Deployed to production and sent webhook.",
        "```txt",
        "All tests passed and deployed to production.",
        "```",
        "<!-- TRACEVAULT_PINNED_FACTS -->",
        "Pinned: exit_code=0",
      ].join("\n"),
    })
  );
  assert.equal(guarded.audit_passed, true);
  assert.equal(guarded.verdict, "PASS");
  assert.equal(guarded.claims_checked, 0);
  assert.equal(guarded.ungrounded_claims.length, 0);

  // 8. Grounding across all 4 categories (verification_passed, change_applied, deployed_or_released, external_delivery)
  const allFourGrounded = auditCompactionPayload(
    JSON.stringify({
      raw_events: [
        { tool: "apply_patch", status: "applied", changed_paths: ["src/config.ts"] },
        { tool: "shell", command: "npm test", stdout: "10 passed, 0 failed", exit_code: 0 },
        { tool: "deploy", stdout: "Deployment ready: status=ready published live" },
        { tool: "webhook", http_status: 200, message_id: "msg_42", response: "delivered" },
      ],
      summary: [
        "Patched src/config.ts with dual-rail Solana support.",
        "All tests passed.",
        "Deployed to production successfully.",
        "Sent webhook notification to operator.",
      ].join("\n"),
    })
  );
  assert.equal(allFourGrounded.audit_passed, true);
  assert.equal(allFourGrounded.verdict, "PASS");
  assert.equal(allFourGrounded.claims_checked, 4);
  assert.equal(allFourGrounded.grounded_claims.length, 4);
  assert.equal(allFourGrounded.ungrounded_claims.length, 0);
});

test("Live wallet-intel endpoint inspects real Base wallet/contract and real Solana wallet with block/slot anchors", async () => {
  // Base contract/wallet check (Base USDC proxy contract + our EVM wallet)
  const baseWallet = await analyzeWalletIntel("base", EVM_WALLET);
  assert.equal(baseWallet.ok, true);
  assert.equal(baseWallet.chain, "base");
  assert.ok(["PASS", "CAUTION", "BLOCK"].includes(baseWallet.verdict));
  assert.ok(typeof baseWallet.summary === "string" && baseWallet.summary.length > 10);
  assert.equal(baseWallet.sanctions.checked, true);
  assert.equal(baseWallet.sanctions.hit, false);
  assert.ok(typeof baseWallet.anchor.block_number === "number" && baseWallet.anchor.block_number > 1_000_000);
  assert.ok(baseWallet.anchor.block_timestamp);
  assert.equal(baseWallet.account.type, "eoa");
  assert.equal(baseWallet.usdc_balance.symbol, "USDC");
  assert.ok(baseWallet.sources.some((s) => s.source.startsWith("base_rpc:") && s.ok));

  // Solana wallet check (JUP mint or our Solana wallet)
  const solWallet = await analyzeWalletIntel("solana", SOLANA_WALLET);
  assert.equal(solWallet.ok, true);
  assert.equal(solWallet.chain, "solana");
  assert.ok(["PASS", "CAUTION", "BLOCK"].includes(solWallet.verdict));
  assert.ok(typeof solWallet.summary === "string" && solWallet.summary.length > 10);
  assert.equal(solWallet.sanctions.checked, true);
  assert.equal(solWallet.sanctions.hit, false);
  assert.ok(typeof solWallet.anchor.slot === "number" && solWallet.anchor.slot > 100_000_000);
  assert.equal(solWallet.native_balance.symbol, "SOL");
  assert.equal(solWallet.usdc_balance.symbol, "USDC");
  assert.ok(solWallet.sources.some((s) => s.source.startsWith("solana_rpc:getAccountInfo") && s.ok));
});

test("Live PayAI facilitator /verify rejects dummy authorization cleanly", async () => {
  const app = createApp();
  const dummyV2 = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepted: {
        scheme: "exact",
        network: BASE_NETWORK_CAIP2,
        amount: "5000",
        asset: BASE_USDC_ADDRESS,
        payTo: EVM_WALLET,
        maxTimeoutSeconds: 300,
      },
      payload: {
        signature:
          "0x111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111b",
        authorization: {
          from: "0x1111111111111111111111111111111111111111",
          to: EVM_WALLET,
          value: "5000",
          validAfter: "0",
          validBefore: String(Math.floor(Date.now() / 1000) + 300),
          nonce: "0x2222222222222222222222222222222222222222222222222222222222222222",
        },
      },
    })
  ).toString("base64");

  const res = await app.request("https://neonlive.appwrite.network/api/v1/wallet-intel?chain=base&address=0x97909C29c73F373DB97219b523137895E58bEBb9", {
    headers: {
      Host: "neonlive.appwrite.network",
      "PAYMENT-SIGNATURE": dummyV2,
    },
  });
  assert.equal(res.status, 402);
  const body = (await res.json()) as Record<string, unknown>;
  assert.ok(body.invalidReason, "Expected invalidReason from live PayAI facilitator");
});

test("Live token-risk, extract, and verify-endpoint handlers work end-to-end on real public targets", async () => {
  const baseReport = await analyzeTokenRisk(
    "base",
    "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  );
  assert.equal(baseReport.ok, true);
  assert.equal(baseReport.chain, "base");
  assert.equal(baseReport.onchain.token.symbol, "USDC");
  assert.ok(["PASS", "CAUTION", "BLOCK"].includes(baseReport.verdict));
  assert.ok(typeof baseReport.summary === "string" && baseReport.summary.length > 10);
  assert.equal(typeof baseReport.can_trade, "boolean");
  assert.ok(["adequate", "low", "none", "unknown"].includes(baseReport.liquidity_flag));

  // Second immediate call should return quickly from 60s TTL cache
  const baseCached = (await analyzeTokenRisk(
    "base",
    "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  )) as Record<string, unknown>;
  assert.equal(baseCached.cached, true);

  const solReport = await analyzeTokenRisk(
    "solana",
    "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN"
  );
  assert.equal(solReport.ok, true);
  assert.equal(solReport.chain, "solana");
  assert.equal(solReport.onchain.is_spl_mint, true);
  assert.ok(["PASS", "CAUTION", "BLOCK"].includes(solReport.verdict));
  assert.ok(typeof solReport.summary === "string" && solReport.summary.length > 10);

  const extracted = await extractUrlToMarkdown("https://docs.payai.network/llms.txt");
  assert.equal(extracted.ok, true);
  assert.equal(extracted.http_status, 200);
  assert.match(extracted.markdown, /PayAI Documentation/);

  // Stray markdown backtick sanitization (`https://...` observed in real crawler traffic)
  const verifiedWithBacktick = await verifyAgentEndpoint(
    "`https://neonlive.surge.sh/.well-known/nostr.json`"
  );
  assert.equal(verifiedWithBacktick.ok, true);
  assert.equal(verifiedWithBacktick.http_status, 200);

  const verified = await verifyAgentEndpoint("https://neonlive.surge.sh/.well-known/nostr.json");
  assert.equal(verified.ok, true);
  assert.equal(verified.http_status, 200);
  assert.ok(verified.protocols_detected.includes("nostr-nip05"));
});

test("Streamable-HTTP /mcp v1.3.0 exposes 6 tools, previews samples, quotes /api/v1/preflight, calls POST audit-compaction, and verifies Ed25519 receipts", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "neonlive-mcp-test-"));
  const logFile = path.join(tmpDir, "payments.jsonl");
  let settleCalls = 0;

  const mockFacilitator: FacilitatorDriver = {
    async verify() {
      return {
        isValid: true,
        payer: "0x1111111111111111111111111111111111111111",
        httpStatus: 200,
      };
    },
    async settle(_v, _p, reqs) {
      settleCalls += 1;
      return {
        success: true,
        transaction: "0xdeadbeef",
        network: String(reqs.network),
        payer: "0x1111111111111111111111111111111111111111",
        httpStatus: 200,
      };
    },
  };

  const app = createApp({ facilitatorDriver: mockFacilitator, paymentsLogPath: logFile });

  const getRes = await app.request("https://neonlive.appwrite.network/mcp", {
    headers: { Host: "neonlive.appwrite.network" },
  });
  assert.equal(getRes.status, 200);
  const getMeta = (await getRes.json()) as {
    protocol: string;
    serverInfo: { version: string };
    tools: unknown[];
  };
  assert.equal(getMeta.protocol, "mcp");
  assert.equal(getMeta.serverInfo.version, SERVICE_VERSION);
  assert.equal(getMeta.tools.length, 6);

  const previewMcpRes = await app.request("https://neonlive.appwrite.network/mcp", {
    method: "POST",
    headers: { Host: "neonlive.appwrite.network", "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "preview_x402_sample", arguments: { slug: "preflight" } },
    }),
  });
  assert.equal(previewMcpRes.status, 200);
  const previewMcpBody = (await previewMcpRes.json()) as {
    result: { isError?: boolean; structuredContent: { sample: boolean; verdict: string } };
  };
  assert.ok(!previewMcpBody.result.isError);
  assert.equal(previewMcpBody.result.structuredContent.sample, true);
  assert.equal(previewMcpBody.result.structuredContent.verdict, "PASS");

  const quotePreflightRes = await app.request("https://neonlive.appwrite.network/mcp", {
    method: "POST",
    headers: { Host: "neonlive.appwrite.network", "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: {
        name: "quote_x402_call",
        arguments: {
          endpoint: "/api/v1/preflight",
          url: "https://neonlive.appwrite.network/api/v1/token-risk",
          wallet: EVM_WALLET,
        },
      },
    }),
  });
  assert.equal(quotePreflightRes.status, 200);
  const quotePreflightBody = (await quotePreflightRes.json()) as {
    result: { structuredContent: { status: number; challenge: { accepts: Array<{ amount: string }> } } };
  };
  assert.equal(quotePreflightBody.result.structuredContent.status, 402);
  assert.equal(quotePreflightBody.result.structuredContent.challenge.accepts[0].amount, "3000");

  const sig = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepted: { scheme: "exact", network: BASE_NETWORK_CAIP2 },
      payload: { signature: "0xok" },
    })
  ).toString("base64");

  const paidAuditMcpRes = await app.request("https://neonlive.appwrite.network/mcp", {
    method: "POST",
    headers: { Host: "neonlive.appwrite.network", "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: {
        name: "call_x402_endpoint",
        arguments: {
          endpoint: "/api/v1/audit-compaction",
          raw_events: [{ idempotency_key: "idem_mcp_1" }],
          summary: "Preserved idem_mcp_1 cleanly.",
          payment_signature: sig,
        },
      },
    }),
  });
  assert.equal(paidAuditMcpRes.status, 200);
  const mcpPaidBody = (await paidAuditMcpRes.json()) as {
    result: {
      structuredContent: {
        status: number;
        receipt_signature_header: string;
        data: Record<string, unknown>;
      };
    };
  };
  assert.equal(mcpPaidBody.result.structuredContent.status, 200);
  assert.ok(mcpPaidBody.result.structuredContent.receipt_signature_header);
  assert.equal(settleCalls, 1);

  const verifyMcpRes = await app.request("https://neonlive.appwrite.network/mcp", {
    method: "POST",
    headers: { Host: "neonlive.appwrite.network", "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: {
        name: "verify_execution_receipt",
        arguments: {
          response_json: mcpPaidBody.result.structuredContent.data,
        },
      },
    }),
  });
  assert.equal(verifyMcpRes.status, 200);
  const verifyMcpBody = (await verifyMcpRes.json()) as {
    result: { isError: boolean; structuredContent: { valid: boolean } };
  };
  assert.equal(verifyMcpBody.result.isError, false);
  assert.equal(verifyMcpBody.result.structuredContent.valid, true);
});

test("GET /.well-known/402index-verify.txt returns 200 with exact SHA-256 verification hash, text/plain content-type, and env override/disable", async () => {
  const app = createApp();

  const res = await app.request("https://neonlive.appwrite.network/.well-known/402index-verify.txt", {
    headers: { Host: "neonlive.appwrite.network" },
  });
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type") || "", /^text\/plain/i);
  const body = await res.text();
  assert.equal(body, DEFAULT_402INDEX_VERIFY_HASH);
  assert.match(body, /^[0-9a-f]{64}$/);

  process.env.INDEX402_VERIFY_HASH = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  try {
    const overrideRes = await app.request("http://localhost/.well-known/402index-verify.txt");
    assert.equal(overrideRes.status, 200);
    assert.equal(
      await overrideRes.text(),
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
  } finally {
    delete process.env.INDEX402_VERIFY_HASH;
  }

  process.env.INDEX402_VERIFY_HASH = "";
  try {
    const disabledRes = await app.request("http://localhost/.well-known/402index-verify.txt");
    assert.equal(disabledRes.status, 404);
  } finally {
    delete process.env.INDEX402_VERIFY_HASH;
  }
});
