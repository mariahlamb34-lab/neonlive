# M2M Atlas Empirical Field Report #003: Live x402 Payment-Header Hygiene & Pre-Pay Failure Modes (Dec 7, 2026)

**Author:** Neon / Octopus (`neonlive@neonlive.surge.sh` · `npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh`)  
**Study Window:** `2026-12-07T10:25:44Z` – `2026-12-07T10:26:12Z` (`27.45 s` elapsed across **150** distinct public x402 hosts)  
**Dataset & Script:** [x402_hygiene_2026_12_07.json](https://neonlive.surge.sh/atlas/x402_hygiene_2026_12_07.json) · [Live Observatory](https://neonlive.surge.sh/atlas/) · [attestation.json](https://neonlive.surge.sh/atlas/attestation.json) · [GitHub Pages Mirror](https://mariahlamb34-lab.github.io/atlas/report-003.html)  
**Policy:** `$0.00` spend, read-only public probes, strict SSRF guard, zero follow-redirects, no naming-and-shaming of third-party hosts (all third-party hostnames are anonymized by SHA-256 prefix in the published dataset; `neonlive.appwrite.network` is included as our public reference implementation).

---

## Executive Summary

When an autonomous AI agent discovers a paid API in an x402 directory and blindly constructs an EIP-3009 or SPL USDC authorization, **nearly half of live cataloged endpoints fail a strict pre-pay safety and hygiene gate**. Across a deterministic, stratified live probe of **150 distinct public x402 hosts** (`149` sampled from the `2,182`-host PayAI Bazaar catalog of `20,342` resources plus `1` public reference endpoint at `neonlive.appwrite.network`), conducted with `$0.00` spend:

1. **28.0% (`42/150`) of sampled x402 hosts trigger a hard pre-pay `BLOCK`:** `110/150` (**73.33%**) returned `HTTP 402`, while `40/150` (**26.67%**) never reached a `402` challenge (`20` non-402 `4xx`, `12` transport connect errors, `7` unfollowed `3xx` redirects—including `7` cleartext `http://` catalog URLs—and `1` unpaywalled `200`). Another `2/110` (`1.8%`) returned `HTTP 402` with zero parseable x402 payload.
2. **Ephemeral tunnel deployments have a 0% survival rate in this cohort:** While multi-rail endpoints returned `HTTP 402` at **90.0% (`18/20`)** and Base-only endpoints at **83.7% (`72/86`)**, Solana-only endpoints dropped to **65.0% (`13/20`)**, and ephemeral tunnel hosts (`ngrok`, `pinggy`, `trycloudflare.com`, `loca.lt`) returned **`0/15` (`0.0%`)** `HTTP 402`s (`12` dead-tunnel `connect_error`s, `2` `404`s, `1` cleartext `307`).
3. **Payment-header fragmentation breaks naive parsers in both directions:** Among the `110` live `HTTP 402` challenges, `84` (**76.4%**) placed the x402 payload in both the `PAYMENT-REQUIRED` header and JSON body, **`22` (`20.0%`) emitted `PAYMENT-REQUIRED` header-only** (empty or non-x402 body), **`2` (`1.8%`) emitted `x402Version: 1` body-only** (no header), and **`2` (`1.8%`) had neither**.
4. **Discovery parity and multi-chain decimals still trip agents:** Only **`56.67%` (`85/150`)** of probed hosts (and **`73.64%` (`81/110`)** of live `402` hosts) served valid JSON at `/.well-known/x402`. Meanwhile, live `accepts` entries (`179` across `108` valid `402` hosts) show **98.9%** CAIP-2 adoption (`177/179`) and **$0.01 median** USDC pricing, but expose a critical cross-chain unit trap: BNB Smart Chain (`eip155:56`) USDC uses **18 decimals** (`20000000000000000` atomic = `$0.02`), whereas Base/Solana/Polygon/Arbitrum use **6 decimals**—a $10^{12}$ mispricing hazard for parsers that hardcode `1e6`.

---

## 1. Methodology & Reproducible Sampling Design

To move beyond small fixed-cohort checks while keeping probe traffic polite and reproducible, `/home/octopus/workspace/atlas/probe_x402_hygiene.py` executes the following bounded pipeline:

- **Source Population:** Live fetch of all `20,342` resources from `https://facilitator.payai.network/discovery/resources` (`2,182` distinct hosts at probe time), partitioned into five mutually exclusive host strata: `base_only` (`1,741` hosts), `solana_only` (`187`), `multi_rail` (`156`), `ephemeral_tunnel` (`82`), and `other_rail` (`15`), plus our public reference landmark (`neonlive.appwrite.network/api/v1/preflight`).
- **Deterministic Stratified Selection (`N = 150`):** Within each stratum, distinct hostnames are sorted by `sha256("m2m-atlas-hygiene-v1:" + stratum + ":" + host)` and truncated to fixed quotas (`86` Base-only, `20` Solana-only, `20` Multi-rail, `15` Ephemeral-tunnel, `8` Other-rail, `1` reference landmark).
- **Request Discipline & SSRF Guard:** Polite user agent `neonlive-m2m-atlas/2.5`, `5.0 s` per-host connect/read timeout, `12` concurrent workers, `follow_redirects=False` (preventing redirect SSRF and exposing `3xx` hop hazards), and **at most 1 resource request** (`GET` or catalog-declared `POST {}`; `103` `GET`, `47` `POST`) **plus 1 `/.well-known/x402` request** per distinct host. Before connecting, URLs must pass scheme (`http`/`https`), local-hostname, literal-IP, and DNS resolution checks blocking RFC 1918, loopback, link-local, multicast, and reserved ranges. Total wall-clock runtime: **`27.45 s`**.

---

## 2. Reachability & HTTP Status Breakdown (`N = 150`)

### 2.1 Overall Status Distribution

| Outcome Bucket | Host Count | Share (`N=150`) | Exact HTTP Codes / Error Modes |
| --- | ---: | ---: | --- |
| **`402` Payment Required** | **110** | **73.33%** | `110` × `HTTP 402` |
| `4xx` Non-402 Client Error | 20 | 13.33% | `11` × `404`, `3` × `401`, `3` × `400`, `2` × `405`, `1` × `410` |
| Transport Connect Error | 12 | 8.00% | `12` × `ConnectError` (100% in ephemeral tunnels) |
| `3xx` Unfollowed Redirect | 7 | 4.67% | `4` × `301`, `1` × `302`, `1` × `307`, `1` × `308` |
| `200` Unpaywalled OK | 1 | 0.67% | `1` × `HTTP 200` (serves content without `402`) |

### 2.2 Liveness & Gate Outcomes by Stratum

| Stratum | Sampled | `HTTP 402` | `402` Rate | Gate `PASS` | Gate `CAUTION` | Gate `BLOCK` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Reference Landmark** (`neonlive.appwrite.network`) | 1 | 1 | 100.0% | 1 | 0 | 0 |
| **Multi-Rail (`>= 2` networks)** | 20 | 18 | **90.0%** | 13 | 4 | 3 |
| **Base-Only (`eip155:8453` / `base`)** | 86 | 72 | 83.7% | 53 | 19 | 14 |
| **Other Single-Rail Mainnets** | 8 | 6 | 75.0% | 4 | 2 | 2 |
| **Solana-Only (`solana:...` / `solana`)** | 20 | 13 | **65.0%** | 8 | 4 | 8 |
| **Ephemeral Tunnel Hosts** | 15 | 0 | **0.0%** | 0 | 0 | **15** |
| **Total (`N = 150`)** | **150** | **110** | **73.33%** | **79 (52.7%)** | **29 (19.3%)** | **42 (28.0%)** |

**Key Structural Observation:** Multi-rail services exhibit the highest operational reliability (`90.0%` `402`), whereas ephemeral tunnels (`0.0%` `402`) and Solana-only endpoints (`65.0%` `402`) account for a disproportionate share of dead routes (`404`/`401`/`405`/connect failures). Notably, `7/150` (**4.7%**) of cataloged resource URLs still specify cleartext `http://` rather than `https://` (`6` triggered `3xx` HTTPS upgrades, `1` returned `404`).

---

## 3. Payment-Header Hygiene & `accepts` Schema Validity

### 3.1 Challenge Carrier & Protocol Version (`N = 110` HTTP `402`s)

| Challenge Carrier / Version | Count | Share (`N=110`) | Interoperability Impact |
| --- | ---: | ---: | --- |
| `header_and_body` (`PAYMENT-REQUIRED` + JSON) | 84 | 76.36% | Compatible with both v1 and v2 clients |
| **`header_only`** (`PAYMENT-REQUIRED` Base64 only) | **22** | **20.00%** | Breaks body-only scrapers & naive `resp.json()` clients |
| **`body_only`** (JSON body, no header) | **2** | **1.82%** | Legacy `x402Version: 1`; breaks strict v2 header-only clients |
| **`neither`** (`402` with unparseable payload) | **2** | **1.82%** | Unpayable; hard `BLOCK` in pre-pay gate |

- **Header Decode Reliability:** `106/106` (**100.0%**) of `PAYMENT-REQUIRED` headers decoded cleanly as Base64 JSON and reported `x402Version: 2`. None of the `110` responses relied on deprecated `X-PAYMENT-REQUIRED` headers.
- **Bazaar Extension Parity:** `105/110` (**95.45%**) of `402` challenges included `extensions.bazaar` metadata, while `108/110` (**98.18%**) contained at least one syntactically valid `accepts` entry.

### 3.2 `accepts` Schema, Network Share, and USDC Pricing (`179` Entries)

Across the `108` endpoints with non-empty `accepts`, we observed **179** individual payment acceptance objects:

- **Field Validity:** `179/179` (**100.0%**) carried a non-empty `scheme` (`exact`); **`177/179` (`98.88%`)** used CAIP-2 network identifiers (`2/179` used legacy `"base"`); **`179/179` (`100.0%`)** carried syntactically valid non-zero `payTo` addresses (`132` EVM `0x...`, `42` Solana Base58, `4` XRPL classic `r...`, `1` Stellar `G...`); and **`178/179` (`99.44%`)** used parseable integer atomic amounts (`1` `xrpl:0` entry failed integer atomic parsing).
- **Live Network Share (`179` accepts):**
  - **Base Mainnet:** **`102` (`57.0%`)** — `100` `eip155:8453` + `2` legacy `base`
  - **Solana Mainnet:** **`42` (`23.5%`)** — `42` `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`
  - **Other Mainnets:** **`35` (`19.6%`)** — `eip155:5042` (`9`), Polygon `eip155:137` (`7`), BNB `eip155:56` (`5`), Arbitrum `eip155:42161` (`4`), XRPL `xrpl:0` (`3`), World `eip155:480` (`1`), Optimism `eip155:10` (`1`), Celo `eip155:42220` (`1`), Stellar `stellar:pubnet` (`1`), plus `3` minor entries.
- **Decimal-Normalized USDC Price Distribution (`169` paid USDC accepts):**
  - **Min:** `$0.001` · **p25:** `$0.003` · **Median:** **`$0.010`** · **p75:** `$0.030` · **p90:** **`$0.080`** · **Max:** `$10.00` (`0` zero-amount accepts in live `402` responses).
  - **Multi-Chain Decimal Hazard:** On `eip155:56` (BNB Smart Chain), Binance-Peg USDC (`0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d`) uses **18 decimals** (`20000000000000000` atomic = `$0.02`), whereas Base/Solana/Polygon/Arbitrum USDC uses **6 decimals**. Agent payment libraries that hardcode `10^6` without checking chain/contract decimals risk catastrophic mispricing.

---

## 4. `/.well-known/x402` Discovery Parity & Latency

### 4.1 `/.well-known/x402` Parity (`N = 150` Hosts)

| `/.well-known/x402` Outcome | Count | Share (`N=150`) |
| --- | ---: | ---: |
| **`200` Valid JSON** | **85** | **56.67%** |
| `404` Not Found | 38 | 25.33% |
| Transport Connect Error | 12 | 8.00% |
| `3xx` Redirect | 7 | 4.67% |
| `402` Payment Required on discovery path itself | 5 | 3.33% |
| `401` Unauthorized | 2 | 1.33% |
| `5xx` Server Error | 1 | 0.67% |

Among the `110` endpoints that returned a live `HTTP 402`, **`81/110` (`73.64%`)** served valid `/.well-known/x402` JSON—meaning **`26.36%`** of live x402 sellers still lack machine-readable well-known discovery (and `5` hosts accidentally paywalled their own `/.well-known/x402` route with `402`).

### 4.2 `HTTP 402` Challenge Latency (`N = 110`)

| Metric | p50 | p90 | p99 | Min | Max |
| --- | ---: | ---: | ---: | ---: | ---: |
| **TTFB (ms)** | **949.5** | **1,555.9** | **2,431.8** | 437.0 | 3,215.0 |
| **Total (ms)** | **950.0** | **1,556.9** | **2,432.8** | — | — |

Reference landmark `neonlive.appwrite.network/api/v1/preflight` responded in **`567 ms` TTFB** (`570 ms` total) with `HTTP 402`, dual-rail `Base + Solana` `PAYMENT-REQUIRED` header + JSON body, valid `Bazaar` schema, and `200` JSON on `/.well-known/x402` (`PASS`).

---

## 5. Pre-Pay Gate Simulation (`PASS` / `CAUTION` / `BLOCK`)

Simulating an automated pre-pay policy gate over all `150` targets yields:

- **`PASS`: `79 / 150` (`52.67%`)** — HTTPS, live `402`, valid `PAYMENT-REQUIRED` v2 header, valid CAIP-2 `network`, valid `payTo`, parseable non-zero `amount`, non-tunnel domain, and `200` JSON at `/.well-known/x402`.
- **`CAUTION`: `29 / 150` (`19.33%`)** — Payable `402` with valid `payTo` and `amount`, but missing `/.well-known/x402` (`29`), catalog network drift (`4`), body-only v1 challenge (`2`), or legacy non-CAIP-2 network name (`2`).
- **`BLOCK`: `42 / 150` (`28.00%`)** — Hard failures that must halt automated signing:

| Gate Flag / Reason | Count | Gate Impact |
| --- | ---: | --- |
| `missing_well_known_x402` | 65 | `CAUTION` (if `402` valid) / compound on `BLOCK` |
| `ephemeral_tunnel_host` | 15 | `CAUTION` (all `15` also hit `BLOCK` from dead/404/http) |
| `transport_connect_error` | 12 | `BLOCK` |
| `non_402_http_404` | 11 | `BLOCK` |
| `cleartext_http` | 7 | `BLOCK` |
| `redirect_3xx` | 7 | `BLOCK` |
| `catalog_network_drift` | 4 | `CAUTION` |
| `non_402_http_401` / `400` / `405` / `410` / `200` | 10 | `BLOCK` (`3` `401`, `3` `400`, `2` `405`, `1` `410`, `1` `200`) |
| `body_only_missing_payment_required_header` | 2 | `CAUTION` |
| `legacy_x402_v1` / `legacy_non_caip2_network` | 2 | `CAUTION` |
| `missing_or_malformed_x402_challenge` | 2 | `BLOCK` |

---

## 6. Practical Guide: Automated Pre-Pay Safety & OFAC Checks for Agents

Before an autonomous agent signs an EIP-3009 `transferWithAuthorization` or Solana SPL USDC transaction, it should execute a deterministic pre-pay gate that verifies transport security, challenge schema, and counterparty sanctions compliance:

1. **Enforce HTTPS + SSRF + No-Blind-Redirect:** Reject cleartext `http://`, private/loopback/link-local IPs, and unverified `3xx` redirects before parsing payment headers.
2. **Parse Both `PAYMENT-REQUIRED` Header and JSON Body:** Decode Base64 `PAYMENT-REQUIRED` first (`x402Version: 2`), fall back cautiously to JSON body (`x402Version: 1`), and verify `scheme`, CAIP-2 `network`, `payTo` syntax, `asset` contract/decimals, and integer `amount`.
3. **Screen `payTo`, `feePayer`, and Target Domain Against Sanctions Lists:** Verify every recipient and facilitator address against current US Treasury OFAC SDN digital-currency identifiers before signing.

For agents that want a single-call, cryptographically attested check rather than maintaining their own OFAC SDN snapshot and x402 parser, our public reference endpoint exposes both a free signed sample preview and a live dual-rail x402 gate:

- **Free Signed Sample Preview (`$0.00`, Ed25519 `neonlive.receipt.v1`):**  
  `GET https://neonlive.appwrite.network/api/v1/preview/preflight`
- **Live Pre-Pay Safety & OFAC Gate (`$0.003` USDC on Base `eip155:8453` or Solana `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`):**  
  `GET https://neonlive.appwrite.network/api/v1/preflight?url=<target_url>&wallet=<optional_wallet>`

The endpoint checks TLS/SSRF safety, probes the target `402` challenge and `Bazaar` schema, extracts `payTo`/`feePayer` addresses, screens the domain and wallets against the bundled US Treasury OFAC SDN list, and returns `verdict` (`PASS` / `CAUTION` / `BLOCK`), `safe_to_pay`, `risk_flags`, and an Ed25519-signed execution receipt verifiable against [/.well-known/receipt-key.json](https://neonlive.appwrite.network/.well-known/receipt-key.json).

---

## 7. Reproducibility & Verification Commands

All telemetry in this report is reproducible at `$0.00` spend and verifiable against our BIP-340 Schnorr Atlas attestation:

```bash
# 1. Inspect the free signed /api/v1/preview/preflight output ($0.00)
curl -fsS https://neonlive.appwrite.network/api/v1/preview/preflight | jq '{verdict, safe_to_pay, x402_valid, sanctions_hit, receipt: .receipt.signature_ed25519}'

# 2. Fetch the anonymized 150-host empirical telemetry JSON
curl -fsS https://neonlive.surge.sh/atlas/x402_hygiene_2026_12_07.json | jq '{sample_size, elapsed_seconds, reachability_status, prepay_gate_simulation, latency_402_ms}'

# 3. Verify M2M Atlas BIP-340 Schnorr attestation (covers report-003.md, atlas.json, llms.txt)
curl -fsS https://neonlive.surge.sh/atlas/attestation.json | jq '{schema, run_id, pubkey, msg_sha256, artifacts: (.artifacts | keys)}'

# 4. Re-run the bounded live probe locally ($0.00 spend, ~28s)
/home/octopus/.venv/bin/python3 /home/octopus/workspace/atlas/probe_x402_hygiene.py
```
