import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { validateDiscoveryExtension } from "@x402/extensions/bazaar";
import { createApp } from "../app.js";
import {
  BASE_NETWORK_CAIP2,
  BASE_USDC_ADDRESS,
  EVM_WALLET,
  SOLANA_NETWORK_CAIP2,
  SOLANA_USDC_MINT,
  SOLANA_WALLET,
} from "../config.js";
import { extractUrlToMarkdown } from "../endpoints/extract.js";
import { analyzeTokenRisk } from "../endpoints/tokenRisk.js";
import { verifyAgentEndpoint } from "../endpoints/verifyEndpoint.js";
import { assertSafePublicUrl, checkIpSafety, SsrfBlockedError } from "../ssrf.js";
import type { FacilitatorDriver } from "../x402.js";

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

test("Free discovery routes return 200 and valid metadata", async () => {
  const app = createApp();

  const healthRes = await app.request("http://localhost/health");
  assert.equal(healthRes.status, 200);
  const health = (await healthRes.json()) as Record<string, unknown>;
  assert.equal(health.status, "ok");
  assert.ok(Array.isArray(health.supported_payment_networks));

  const llmsRes = await app.request("http://localhost/llms.txt");
  assert.equal(llmsRes.status, 200);
  const llmsText = await llmsRes.text();
  assert.match(llmsText, /\/api\/v1\/token-risk/);
  assert.match(llmsText, /\/api\/v1\/extract/);
  assert.match(llmsText, /\/api\/v1\/verify-endpoint/);

  const wkRes = await app.request("http://localhost/.well-known/x402.json");
  assert.equal(wkRes.status, 200);
  const wk = (await wkRes.json()) as { resources: unknown[] };
  assert.equal(wk.resources.length, 3);

  const htmlRes = await app.request("http://localhost/", {
    headers: { Accept: "text/html" },
  });
  assert.equal(htmlRes.status, 200);
  assert.match(await htmlRes.text(), /NeonLive Agent Intelligence API/);
});

test("Unpaid GET and HEAD on all 3 paid routes return spec-valid x402 402 challenges and valid Bazaar schemas", async () => {
  const app = createApp();
  const routes: Array<[string, string]> = [
    ["/api/v1/token-risk", "10000"],
    ["/api/v1/extract", "5000"],
    ["/api/v1/verify-endpoint", "5000"],
  ];

  for (const [routePath, expectedAmount] of routes) {
    const res = await app.request(`https://test-node.trycloudflare.com${routePath}`, {
      headers: { Host: "test-node.trycloudflare.com" },
    });
    assert.equal(res.status, 402);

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
    assert.equal(body.resource.url, `https://test-node.trycloudflare.com${routePath}`);
    assert.ok(Array.isArray(body.accepts) && body.accepts.length >= 1);

    const baseOpt = body.accepts.find((a: Record<string, string>) => a.network === BASE_NETWORK_CAIP2);
    assert.ok(baseOpt);
    assert.equal(baseOpt.payTo, EVM_WALLET);
    assert.equal(baseOpt.asset, BASE_USDC_ADDRESS);
    assert.equal(baseOpt.amount, expectedAmount);

    const solOpt = body.accepts.find((a: Record<string, string>) => a.network === SOLANA_NETWORK_CAIP2);
    if (solOpt) {
      assert.equal(solOpt.payTo, SOLANA_WALLET);
      assert.equal(solOpt.asset, SOLANA_USDC_MINT);
      assert.equal(solOpt.amount, expectedAmount);
    }

    const bazaarValid = validateDiscoveryExtension(body.extensions.bazaar);
    assert.equal(bazaarValid.valid, true, `Bazaar validation errors: ${bazaarValid.errors?.join(", ")}`);

    // HEAD probe check (required by PayAI Bazaar catalog probe)
    const headRes = await app.request(`https://test-node.trycloudflare.com${routePath}`, {
      method: "HEAD",
      headers: { Host: "test-node.trycloudflare.com" },
    });
    assert.equal(headRes.status, 402);
    assert.ok(headRes.headers.get("payment-required"));
  }
});

test("x402 middleware handles malformed headers, verify failures, pre-settle SSRF blocks, and v1/v2 settlements", async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "neonlive-x402-test-"));
  const logFile = path.join(tmpDir, "payments.jsonl");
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
        transaction: "0xabcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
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

  // 3. Valid signature BUT SSRF targets (127.0.0.1, 169.254.169.254, 10.0.0.1, file://) -> 403 AND settle() NOT called!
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

  // 4. Valid v2 paid call -> 200 + PAYMENT-RESPONSE header + settleCalls === 1
  const okRes = await app.request(
    "http://localhost/api/v1/extract?url=https%3A%2F%2Fneonlive.surge.sh%2F",
    { headers: { "PAYMENT-SIGNATURE": goodSigPayload } }
  );
  assert.equal(okRes.status, 200);
  assert.equal(settleCalls, 1);
  const paymentRespHdr = okRes.headers.get("payment-response");
  assert.ok(paymentRespHdr);
  const receipt = JSON.parse(Buffer.from(paymentRespHdr, "base64").toString("utf8"));
  assert.equal(receipt.success, true);

  // 5. Valid v1 X-PAYMENT call -> 200 + X-PAYMENT-RESPONSE header + settleCalls === 2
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

  // Check payments.jsonl entries and verify zero raw signatures leaked
  const logRaw = await fs.readFile(logFile, "utf8");
  assert.ok(!logRaw.includes("0xok_v1"), "Payment log must never contain raw signatures");
  const logLines = logRaw.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(logLines.length, 12);
  assert.equal(logLines[logLines.length - 1].status, "settled");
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

  const res = await app.request("https://neonlive.surge.sh/api/v1/extract?url=https://example.com", {
    headers: {
      Host: "neonlive.surge.sh",
      "PAYMENT-SIGNATURE": dummyV2,
    },
  });
  assert.equal(res.status, 402);
  const body = (await res.json()) as Record<string, unknown>;
  assert.ok(body.invalidReason, "Expected invalidReason from live PayAI facilitator");
});

test("Live token-risk endpoint analyzes real Base token (USDC) and real Solana mint (JUP)", async () => {
  const baseReport = await analyzeTokenRisk(
    "base",
    "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  );
  assert.equal(baseReport.ok, true);
  assert.equal(baseReport.chain, "base");
  assert.equal(baseReport.onchain.is_contract, true);
  assert.ok(baseReport.onchain.bytecode_bytes > 100);
  assert.equal(baseReport.onchain.token.symbol, "USDC");
  assert.equal(baseReport.onchain.token.decimals, 6);
  assert.ok(baseReport.sources.some((s) => s.source.startsWith("base_rpc") && s.ok));

  const solReport = await analyzeTokenRisk(
    "solana",
    "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN"
  );
  assert.equal(solReport.ok, true);
  assert.equal(solReport.chain, "solana");
  assert.equal(solReport.onchain.is_spl_mint, true);
  assert.equal(solReport.onchain.decimals, 6);
  assert.ok(solReport.onchain.top_holders && solReport.onchain.top_holders.accounts.length > 0);
  assert.ok(solReport.sources.some((s) => s.source.startsWith("solana_rpc:getAccountInfo") && s.ok));
});

test("Live extract and verify-endpoint handlers work end-to-end on real public targets", async () => {
  const extracted = await extractUrlToMarkdown("https://docs.payai.network/llms.txt");
  assert.equal(extracted.ok, true);
  assert.equal(extracted.http_status, 200);
  assert.ok(extracted.byte_count > 500);
  assert.ok(extracted.word_count > 50);
  assert.equal(extracted.llms_txt.present, true);
  assert.match(extracted.markdown, /PayAI Documentation/);

  const verified = await verifyAgentEndpoint("https://neonlive.surge.sh/.well-known/nostr.json");
  assert.equal(verified.ok, true);
  assert.equal(verified.http_status, 200);
  assert.equal(verified.tls.valid, true);
  assert.ok(verified.protocols_detected.includes("nostr-nip05"));
  assert.ok(verified.discovery.nostr_nip05_names.includes("neonlive"));
});

test("Streamable-HTTP /mcp handles GET discovery, initialize, tools/list, quote_x402_call, and paid call_x402_endpoint", async () => {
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

  const getRes = await app.request("https://neonlive-x402.onrender.com/mcp", {
    headers: { Host: "neonlive-x402.onrender.com" },
  });
  assert.equal(getRes.status, 200);
  const getMeta = (await getRes.json()) as { protocol: string; endpoint: string; tools: unknown[] };
  assert.equal(getMeta.protocol, "mcp");
  assert.equal(getMeta.endpoint, "https://neonlive-x402.onrender.com/mcp");
  assert.equal(getMeta.tools.length, 4);

  const initRes = await app.request("https://neonlive-x402.onrender.com/mcp", {
    method: "POST",
    headers: { Host: "neonlive-x402.onrender.com", "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
    }),
  });
  assert.equal(initRes.status, 200);
  const initBody = (await initRes.json()) as { result: { protocolVersion: string; serverInfo: { name: string } } };
  assert.equal(initBody.result.protocolVersion, "2025-03-26");
  assert.equal(initBody.result.serverInfo.name, "neonlive-agent-intelligence");

  const notifRes = await app.request("https://neonlive-x402.onrender.com/mcp", {
    method: "POST",
    headers: { Host: "neonlive-x402.onrender.com", "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
  });
  assert.equal(notifRes.status, 202);

  const listRes = await app.request("https://neonlive-x402.onrender.com/mcp", {
    method: "POST",
    headers: { Host: "neonlive-x402.onrender.com", "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
  });
  assert.equal(listRes.status, 200);
  const listBody = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
  assert.deepEqual(
    listBody.result.tools.map((t) => t.name),
    ["get_x402_catalog", "get_service_health", "quote_x402_call", "call_x402_endpoint"]
  );

  const quoteRes = await app.request("https://neonlive-x402.onrender.com/mcp", {
    method: "POST",
    headers: { Host: "neonlive-x402.onrender.com", "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "quote_x402_call", arguments: { endpoint: "/api/v1/token-risk", chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" } },
    }),
  });
  assert.equal(quoteRes.status, 200);
  const quoteBody = (await quoteRes.json()) as {
    result: { structuredContent: { status: number; payment_required_header: string; challenge: { resource: { url: string } } } };
  };
  assert.equal(quoteBody.result.structuredContent.status, 402);
  assert.ok(quoteBody.result.structuredContent.payment_required_header);
  assert.equal(quoteBody.result.structuredContent.challenge.resource.url, "https://neonlive-x402.onrender.com/api/v1/token-risk");
  assert.equal(settleCalls, 0);

  const sig = Buffer.from(
    JSON.stringify({ x402Version: 2, accepted: { scheme: "exact", network: BASE_NETWORK_CAIP2 }, payload: { signature: "0xok" } })
  ).toString("base64");
  const paidRes = await app.request("https://neonlive-x402.onrender.com/mcp", {
    method: "POST",
    headers: { Host: "neonlive-x402.onrender.com", "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "call_x402_endpoint",
        arguments: {
          endpoint: "/api/v1/verify-endpoint",
          url: "https://neonlive.surge.sh/.well-known/nostr.json",
          payment_signature: sig,
        },
      },
    }),
  });
  assert.equal(paidRes.status, 200);
  const paidBody = (await paidRes.json()) as {
    result: { structuredContent: { status: number; payment_response_header: string; data: { ok: boolean } } };
  };
  assert.equal(paidBody.result.structuredContent.status, 200);
  assert.equal(paidBody.result.structuredContent.data.ok, true);
  assert.ok(paidBody.result.structuredContent.payment_response_header);
  assert.equal(settleCalls, 1);
});
