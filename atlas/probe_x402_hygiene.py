#!/home/octopus/.venv/bin/python3
"""Reproducible live x402 payment-header hygiene & pre-pay failure-mode prober.

Policy:
  - $0.00 spend (never signs or submits payments)
  - Strict SSRF guard (scheme check, hostname check, pre-connect DNS IP validation)
  - No redirects followed (follow_redirects=False) to prevent redirect SSRF & observe 3xx
  - Polite User-Agent: neonlive-m2m-atlas/2.5
  - 5.0s per-host timeout, bounded concurrency (12 workers)
  - Max 1 resource request + 1 /.well-known/x402 check per distinct host
  - Deterministic stratified sample of 150 distinct public x402 hosts
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import statistics
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

import httpx

PAYAI_URL = "https://facilitator.payai.network/discovery/resources"
USER_AGENT = "neonlive-m2m-atlas/2.5 (+https://neonlive.surge.sh/atlas/)"
SAMPLE_SEED = "m2m-atlas-hygiene-v1"
DEFAULT_OUT = Path("/home/octopus/workspace/atlas/data/x402_hygiene_2026_12_07.json")

EPHEMERAL_TUNNEL_MARKERS = (
    "pinggy",
    "ngrok",
    "trycloudflare.com",
    "loca.lt",
    "localtunnel",
    "serveo.net",
    "bore.pub",
)

TESTNET_MARKERS = (
    "sepolia",
    "testnet",
    "devnet",
    "amoy",
    "fuji",
    "eip155:84532",
    "eip155:11155111",
    "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    "solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z",
)

USDC_DECIMALS = 1_000_000
KNOWN_USDC_CONTRACTS = {
    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",  # Base USDC
    "0xaf88d065e77c8cc2239327c5edb3a432268e5831",  # Arbitrum USDC
    "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",  # Polygon USDC
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",  # Ethereum USDC
    "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e",  # Avalanche USDC
    "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d",  # BNB Chain Binance-Peg USDC (18 decimals)
    "epjfwdd5aufqssqem2qn1xzybapc8g4weggkzwytdt1v",  # Solana USDC
}
EIGHTEEN_DECIMAL_USDC_CHAINS = {"eip155:56"}
EIGHTEEN_DECIMAL_USDC_CONTRACTS = {"0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d"}

EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
ZERO_EVM_RE = re.compile(r"^0x0{40}$")
SOLANA_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
CAIP2_RE = re.compile(r"^[a-z0-9]{3,8}:[A-Za-z0-9_-]{1,64}$")

REFERENCE_LANDMARKS = [
    {
        "host": "neonlive.appwrite.network",
        "url": "https://neonlive.appwrite.network/api/v1/preflight",
        "method": "GET",
        "stratum": "reference_landmark",
        "catalog_accepts": [],
    },
]

STRATA_QUOTAS = {
    "base_only": 86,
    "solana_only": 20,
    "multi_rail": 20,
    "ephemeral_tunnel": 15,
    "other_rail": 8,
}


def load_proxy_env() -> None:
    env_file = Path("/etc/environment")
    if not env_file.exists():
        return
    wanted = {"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"}
    try:
        for line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k in wanted and k not in os.environ and v:
                os.environ[k] = v
    except Exception:
        pass


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clean_url(raw: Any) -> Optional[str]:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip().rstrip(".,;`")
    try:
        p = urlparse(s)
    except Exception:
        return None
    if p.scheme.lower() not in ("http", "https") or not p.netloc or not p.hostname:
        return None
    return s


def is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


async def check_ssrf_safe(url: str) -> tuple[bool, Optional[str]]:
    """Verify URL scheme, hostname, and resolved DNS IPs are strictly public."""
    try:
        p = urlparse(url)
    except Exception as exc:
        return False, f"invalid_url:{exc}"
    scheme = p.scheme.lower()
    if scheme not in ("http", "https"):
        return False, f"disallowed_scheme:{scheme}"
    host = (p.hostname or "").strip().lower()
    if not host:
        return False, "missing_host"
    if host in ("localhost", "ip6-localhost", "broadcasthost") or host.endswith(
        (".local", ".internal", ".localhost", ".localdomain")
    ):
        return False, f"blocked_hostname:{host}"

    # Literal IP check
    try:
        ipaddress.ip_address(host)
        if not is_public_ip(host):
            return False, f"non_public_ip_literal:{host}"
        return True, None
    except ValueError:
        pass

    # If outbound proxy is configured in env, DNS resolution happens at proxy or locally;
    # still perform local getaddrinfo check when possible without blocking if proxy-only DNS.
    port = p.port or (443 if scheme == "https" else 80)
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(host, port, type=socket.SOCK_STREAM),
            timeout=2.5,
        )
    except Exception:
        # Let HTTP client resolve/fail cleanly as dns_error if DNS lookup fails
        return True, None

    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0]).split("%")[0]
        # Transparent proxy Fake-IP DNS (RFC 2544 198.18.0.0/15) maps public domains
        # locally when HTTP_PROXY/HTTPS_PROXY is configured; real private/loopback/link-local IPs remain blocked.
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                (os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or os.environ.get("HTTP_PROXY"))
                and isinstance(ip_obj, ipaddress.IPv4Address)
                and ip_obj in ipaddress.IPv4Network("198.18.0.0/15")
            ):
                continue
        except ValueError:
            return False, f"invalid_resolved_ip:{ip_str}"
        if not is_public_ip(ip_str):
            return False, f"resolved_non_public_ip:{ip_str}"
    return True, None


def extract_payai_method(item: dict[str, Any]) -> str:
    m = item.get("method")
    if isinstance(m, str) and m.upper() in ("GET", "POST", "PUT", "DELETE", "HEAD"):
        return m.upper()
    bazaar_in = (
        (item.get("extensions") or {})
        .get("bazaar", {})
        .get("info", {})
        .get("input", {})
    )
    if isinstance(bazaar_in, dict):
        bm = bazaar_in.get("method")
        if isinstance(bm, str) and bm.upper() in ("GET", "POST", "PUT", "DELETE", "HEAD"):
            return bm.upper()
    return "GET"


def classify_stratum(host: str, accepts: list[Any]) -> str:
    if any(m in host for m in EPHEMERAL_TUNNEL_MARKERS):
        return "ephemeral_tunnel"
    nets = [str(a.get("network") or "").strip() for a in accepts if isinstance(a, dict)]
    uniq = {n for n in nets if n}
    has_base = any(n in ("eip155:8453", "base") for n in uniq)
    has_sol = any(n.startswith("solana") for n in uniq)
    if len(uniq) >= 2:
        return "multi_rail"
    if has_base and not has_sol:
        return "base_only"
    if has_sol and not has_base:
        return "solana_only"
    return "other_rail"


def validate_payto(addr: Any, network: str) -> tuple[bool, str]:
    if not isinstance(addr, str) or not addr.strip():
        return False, "missing"
    s = addr.strip()
    net_l = (network or "").lower()
    if net_l.startswith("solana"):
        if SOLANA_ADDR_RE.match(s):
            return True, "solana_base58"
        return False, "invalid_solana"
    if net_l.startswith("eip155:") or net_l in ("base", "ethereum", "polygon", "arbitrum", "optimism", "avalanche", "bsc"):
        if ZERO_EVM_RE.match(s):
            return False, "zero_evm_address"
        if EVM_ADDR_RE.match(s):
            return True, "evm_hex"
        return False, "invalid_evm"
    if net_l.startswith("stellar:"):
        if re.match(r"^G[A-Z2-7]{55}$", s):
            return True, "stellar_g"
        return False, "invalid_stellar"
    if net_l.startswith("xrpl:"):
        if re.match(r"^r[1-9A-HJ-NP-Za-km-z]{24,34}$", s):
            return True, "xrpl_classic"
        return False, "invalid_xrpl"
    # Fallback syntax check
    if ZERO_EVM_RE.match(s):
        return False, "zero_evm_address"
    if EVM_ADDR_RE.match(s):
        return True, "evm_hex"
    if SOLANA_ADDR_RE.match(s):
        return True, "solana_base58"
    return False, "unrecognized_format"


def normalize_network_bucket(net: str) -> str:
    nl = (net or "").strip().lower()
    if nl in ("eip155:8453", "base"):
        return "base_mainnet"
    if nl.startswith("solana:5eykt4usfv8p8njdtrepy1vzqkqzkvdp") or nl == "solana":
        return "solana_mainnet"
    if any(t in nl for t in TESTNET_MARKERS):
        return "testnet"
    if not nl:
        return "missing"
    return "other_mainnet"


def is_caip2(net: str) -> bool:
    return bool(CAIP2_RE.match((net or "").strip()))


def is_testnet(net: str) -> bool:
    nl = (net or "").strip().lower()
    return any(t in nl for t in TESTNET_MARKERS)


def parse_x402_payload(headers: httpx.Headers, body_bytes: bytes) -> dict[str, Any]:
    header_used: Optional[str] = None
    header_raw_present = False
    header_decode_ok = False
    header_obj: Optional[dict[str, Any]] = None

    for hname in ("payment-required", "x-payment-required", "x-payment"):
        val = headers.get(hname)
        if not val:
            continue
        header_raw_present = True
        header_used = hname
        try:
            padded = val.strip() + "=" * (-len(val.strip()) % 4)
            decoded = base64.b64decode(padded).decode("utf-8", errors="strict")
            parsed = json.loads(decoded)
            if isinstance(parsed, dict):
                header_obj = parsed
                header_decode_ok = True
                break
        except Exception:
            # Try plain JSON in header just in case
            try:
                parsed = json.loads(val)
                if isinstance(parsed, dict):
                    header_obj = parsed
                    header_decode_ok = True
                    break
            except Exception:
                pass

    body_obj: Optional[dict[str, Any]] = None
    body_parse_ok = False
    if body_bytes:
        try:
            parsed_body = json.loads(body_bytes.decode("utf-8", errors="strict"))
            if isinstance(parsed_body, dict) and (
                "accepts" in parsed_body or "x402Version" in parsed_body or "paymentRequirements" in parsed_body
            ):
                body_obj = parsed_body
                body_parse_ok = True
        except Exception:
            pass

    if header_obj is not None and body_obj is not None:
        carrier = "header_and_body"
    elif header_obj is not None:
        carrier = "header_only"
    elif body_obj is not None:
        carrier = "body_only"
    else:
        carrier = "neither"

    primary = header_obj if header_obj is not None else body_obj
    x402_version = None
    if primary is not None:
        x402_version = primary.get("x402Version")
    elif body_obj is not None:
        x402_version = body_obj.get("x402Version")

    accepts_raw = []
    if primary is not None:
        cand = primary.get("accepts")
        if cand is None:
            cand = primary.get("paymentRequirements")
        if isinstance(cand, list):
            accepts_raw = [a for a in cand if isinstance(a, dict)]

    extensions = primary.get("extensions") if isinstance(primary, dict) and isinstance(primary.get("extensions"), dict) else {}
    has_bazaar = isinstance(extensions.get("bazaar"), dict)

    parsed_accepts = []
    for a in accepts_raw:
        scheme = str(a.get("scheme") or "").strip()
        network = str(a.get("network") or "").strip()
        pay_to = a.get("payTo")
        asset = str(a.get("asset") or "").strip()
        raw_amt = a.get("amount") if a.get("amount") is not None else a.get("maxAmountRequired")
        amt_valid = False
        amt_int: Optional[int] = None
        if raw_amt is not None:
            try:
                amt_int = int(str(raw_amt).strip())
                amt_valid = amt_int >= 0
            except ValueError:
                amt_valid = False

        extra = a.get("extra") if isinstance(a.get("extra"), dict) else {}
        asset_name = str(extra.get("name") or "").lower()
        is_usdc = (
            asset_name in ("usd coin", "usdc")
            or asset.lower() in KNOWN_USDC_CONTRACTS
        )
        decimals = (
            10**18
            if (network.lower() in EIGHTEEN_DECIMAL_USDC_CHAINS or asset.lower() in EIGHTEEN_DECIMAL_USDC_CONTRACTS)
            else USDC_DECIMALS
        )
        usd_amount = (amt_int / decimals) if (amt_valid and amt_int is not None and is_usdc) else None

        payto_ok, payto_kind = validate_payto(pay_to, network)
        parsed_accepts.append(
            {
                "scheme": scheme or None,
                "scheme_valid": bool(scheme),
                "network": network or None,
                "network_bucket": normalize_network_bucket(network),
                "is_caip2": is_caip2(network),
                "is_testnet": is_testnet(network),
                "payto_valid": payto_ok,
                "payto_kind": payto_kind,
                "asset_present": bool(asset),
                "amount_valid": amt_valid,
                "amount_atomic": amt_int,
                "is_zero_amount": (amt_int == 0) if amt_int is not None else False,
                "is_usdc": is_usdc,
                "usd_amount": round(usd_amount, 6) if usd_amount is not None else None,
            }
        )

    return {
        "carrier": carrier,
        "header_name": header_used,
        "header_raw_present": header_raw_present,
        "header_decode_ok": header_decode_ok,
        "body_parse_ok": body_parse_ok,
        "x402_version": x402_version,
        "has_bazaar_extension": has_bazaar,
        "accepts_count": len(parsed_accepts),
        "accepts": parsed_accepts,
    }


def classify_error(exc: Exception) -> str:
    msg = f"{type(exc).__name__}: {exc}".lower()
    if isinstance(exc, httpx.TimeoutException) or "timeout" in msg or "timed out" in msg:
        return "timeout"
    if "ssl" in msg or "certificate" in msg or "tls" in msg or "handshake" in msg:
        return "tls_error"
    if "name or service not known" in msg or "nodename" in msg or "dns" in msg or "getaddrinfo" in msg:
        return "dns_error"
    if isinstance(exc, httpx.ConnectError) or "connect" in msg:
        return "connect_error"
    return "other_error"


def classify_status_bucket(status: Optional[int], err_kind: Optional[str]) -> str:
    if err_kind:
        return err_kind
    if status is None:
        return "other_error"
    if status == 402:
        return "402"
    if status == 200:
        return "200"
    if 200 < status < 300:
        return "2xx_other"
    if 300 <= status < 400:
        return "3xx"
    if 400 <= status < 500:
        return "4xx_other"
    if 500 <= status < 600:
        return "5xx"
    return "other_error"


def simulate_prepay_gate(
    scheme: str,
    is_tunnel: bool,
    status_bucket: str,
    status_code: Optional[int],
    x402: Optional[dict[str, Any]],
    wk_status: str,
    catalog_accepts: list[Any],
) -> tuple[str, list[str]]:
    block_reasons: list[str] = []
    caution_reasons: list[str] = []

    if status_bucket == "ssrf_blocked":
        block_reasons.append("ssrf_blocked")
    if scheme != "https":
        block_reasons.append("cleartext_http")
    if status_bucket == "ssrf_blocked":
        pass
    elif status_bucket in ("dns_error", "tls_error", "timeout", "connect_error", "other_error"):
        block_reasons.append(f"transport_{status_bucket}")
    elif status_bucket == "3xx":
        block_reasons.append("redirect_3xx")
    elif status_bucket != "402":
        block_reasons.append(f"non_402_http_{status_code}")

    if status_bucket == "402":
        if not x402 or x402["carrier"] == "neither":
            block_reasons.append("missing_or_malformed_x402_challenge")
        else:
            if x402["header_raw_present"] and not x402["header_decode_ok"]:
                block_reasons.append("malformed_payment_required_header")
            accepts = x402["accepts"]
            if not accepts:
                block_reasons.append("empty_accepts")
            else:
                any_valid_accept = any(
                    a["scheme_valid"] and a["payto_valid"] and a["amount_valid"] and a["asset_present"]
                    for a in accepts
                )
                if not any(a["payto_valid"] for a in accepts):
                    block_reasons.append("invalid_or_missing_payto")
                if not any(a["amount_valid"] for a in accepts):
                    block_reasons.append("unparseable_amount")
                if not any(a["scheme_valid"] for a in accepts):
                    block_reasons.append("missing_scheme")
                if not any_valid_accept and not block_reasons:
                    block_reasons.append("incomplete_accepts_schema")

                # Caution checks on valid 402
                if x402["carrier"] == "body_only":
                    caution_reasons.append("body_only_missing_payment_required_header")
                elif x402["header_name"] in ("x-payment-required", "x-payment"):
                    caution_reasons.append("legacy_x_payment_header")
                if x402["x402_version"] == 1:
                    caution_reasons.append("legacy_x402_v1")
                if all(not a["is_caip2"] for a in accepts):
                    caution_reasons.append("legacy_non_caip2_network")
                if any(a["is_testnet"] for a in accepts):
                    caution_reasons.append("testnet_network_advertised")
                if all(a["is_zero_amount"] for a in accepts):
                    caution_reasons.append("zero_amount_accept")

                # Catalog drift check (network mismatch)
                cat_nets = {
                    str(c.get("network") or "").strip()
                    for c in catalog_accepts
                    if isinstance(c, dict) and c.get("network")
                }
                live_nets = {str(a["network"] or "").strip() for a in accepts if a.get("network")}
                if cat_nets and live_nets and cat_nets.isdisjoint(live_nets):
                    caution_reasons.append("catalog_network_drift")

    if is_tunnel:
        caution_reasons.append("ephemeral_tunnel_host")
    if wk_status != "200_valid_json":
        caution_reasons.append("missing_well_known_x402")

    if block_reasons:
        return "BLOCK", block_reasons + caution_reasons
    if caution_reasons:
        return "CAUTION", caution_reasons
    return "PASS", []


async def probe_single_host(
    client: httpx.AsyncClient,
    sem: asyncio.Semaphore,
    target: dict[str, Any],
) -> dict[str, Any]:
    async with sem:
        url = target["url"]
        host = target["host"]
        method = target["method"]
        parsed_u = urlparse(url)
        scheme = parsed_u.scheme.lower()
        is_tunnel = any(m in host for m in EPHEMERAL_TUNNEL_MARKERS)

        ssrf_ok, ssrf_reason = await check_ssrf_safe(url)
        if not ssrf_ok:
            verdict, reasons = simulate_prepay_gate(
                scheme, is_tunnel, "ssrf_blocked", None, None, "skipped_ssrf", target["catalog_accepts"]
            )
            return {
                "host_id": "neonlive.appwrite.network" if host == "neonlive.appwrite.network" else hashlib.sha256(host.encode()).hexdigest()[:16],
                "stratum": target["stratum"],
                "scheme": scheme,
                "is_tunnel": is_tunnel,
                "method": method,
                "status_code": None,
                "status_bucket": "ssrf_blocked",
                "error": ssrf_reason,
                "ttfb_ms": None,
                "total_ms": None,
                "x402": None,
                "well_known_x402_status": "skipped_ssrf",
                "gate_verdict": verdict,
                "gate_reasons": reasons,
            }

        # 1) Probe primary x402 resource endpoint (max 1 request to resource URL)
        t0 = time.monotonic()
        status_code: Optional[int] = None
        err_kind: Optional[str] = None
        err_msg: Optional[str] = None
        ttfb_ms: Optional[int] = None
        total_ms: Optional[int] = None
        x402_parsed: Optional[dict[str, Any]] = None

        req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json, */*"}
        jbody = {} if method == "POST" else None
        try:
            async with client.stream(method, url, headers=req_headers, json=jbody) as resp:
                ttfb_ms = int(round((time.monotonic() - t0) * 1000))
                status_code = resp.status_code
                chunks: list[bytes] = []
                read_bytes = 0
                async for ch in resp.aiter_bytes():
                    if not ch:
                        continue
                    rem = 65536 - read_bytes
                    if rem <= 0:
                        break
                    piece = ch[:rem]
                    chunks.append(piece)
                    read_bytes += len(piece)
                    if read_bytes >= 65536:
                        break
                total_ms = int(round((time.monotonic() - t0) * 1000))
                body_bytes = b"".join(chunks)
                if status_code == 402:
                    x402_parsed = parse_x402_payload(resp.headers, body_bytes)
        except Exception as exc:
            total_ms = int(round((time.monotonic() - t0) * 1000))
            err_kind = classify_error(exc)
            err_msg = f"{type(exc).__name__}"

        status_bucket = classify_status_bucket(status_code, err_kind)

        # 2) Optional /.well-known/x402 discovery check (max 1 request per host)
        wk_url = f"{scheme}://{parsed_u.netloc}/.well-known/x402"
        wk_status = "error"
        wk_http_code: Optional[int] = None
        try:
            wk_resp = await client.get(wk_url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
            wk_http_code = wk_resp.status_code
            if wk_resp.status_code == 200:
                try:
                    wk_json = wk_resp.json()
                    if isinstance(wk_json, (dict, list)):
                        wk_status = "200_valid_json"
                    else:
                        wk_status = "200_non_json"
                except Exception:
                    ctype = (wk_resp.headers.get("content-type") or "").lower()
                    wk_status = "200_html_or_text" if "html" in ctype or "text" in ctype else "200_invalid_json"
            elif wk_resp.status_code == 404:
                wk_status = "404_not_found"
            elif 300 <= wk_resp.status_code < 400:
                wk_status = "3xx_redirect"
            elif 400 <= wk_resp.status_code < 500:
                wk_status = f"4xx_{wk_resp.status_code}"
            elif 500 <= wk_resp.status_code < 600:
                wk_status = "5xx"
            else:
                wk_status = f"http_{wk_resp.status_code}"
        except Exception as exc:
            wk_status = classify_error(exc)

        verdict, reasons = simulate_prepay_gate(
            scheme,
            is_tunnel,
            status_bucket,
            status_code,
            x402_parsed,
            wk_status,
            target["catalog_accepts"],
        )

        return {
            "host_id": (
                host if host == "neonlive.appwrite.network"
                else hashlib.sha256(host.encode("utf-8")).hexdigest()[:16]
            ),
            "stratum": target["stratum"],
            "scheme": scheme,
            "is_tunnel": is_tunnel,
            "method": method,
            "status_code": status_code,
            "status_bucket": status_bucket,
            "error": err_msg,
            "ttfb_ms": ttfb_ms,
            "total_ms": total_ms,
            "x402": x402_parsed,
            "well_known_x402_status": wk_status,
            "well_known_x402_http_code": wk_http_code,
            "gate_verdict": verdict,
            "gate_reasons": reasons,
        }


def percentile(sorted_vals: list[float], pct: float) -> Optional[float]:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


async def run_study(out_path: Path, timeout_s: float = 5.0, concurrency: int = 12) -> dict[str, Any]:
    load_proxy_env()
    t_start = time.monotonic()

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout_s, connect=timeout_s),
        follow_redirects=False,
        limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
    ) as client:
        # 1) Fetch live PayAI catalog
        r0 = await client.get(f"{PAYAI_URL}?limit=1000&offset=0", headers={"User-Agent": USER_AGENT})
        r0.raise_for_status()
        d0 = r0.json()
        reported_total = int((d0.get("pagination") or {}).get("total") or len(d0.get("items") or []))
        items: list[dict[str, Any]] = list(d0.get("items") or [])

        sem_cat = asyncio.Semaphore(8)

        async def fetch_page(off: int) -> list[dict[str, Any]]:
            async with sem_cat:
                try:
                    rp = await client.get(
                        f"{PAYAI_URL}?limit=1000&offset={off}",
                        headers={"User-Agent": USER_AGENT},
                    )
                    if rp.status_code == 200:
                        return list(rp.json().get("items") or [])
                except Exception:
                    pass
                return []

        offsets = list(range(1000, min(reported_total, 40000), 1000))
        if offsets:
            pages = await asyncio.gather(*(fetch_page(o) for o in offsets))
            for p in pages:
                items.extend(p)

        # Deduplicate by distinct hostname and build strata pools
        by_host: dict[str, dict[str, Any]] = {}
        landmark_hosts = {lm["host"] for lm in REFERENCE_LANDMARKS}
        for it in items:
            cu = clean_url(it.get("resource"))
            if not cu:
                continue
            host = (urlparse(cu).hostname or "").lower()
            if not host or host in landmark_hosts:
                continue
            if host not in by_host:
                accepts = [a for a in (it.get("accepts") or []) if isinstance(a, dict)]
                by_host[host] = {
                    "host": host,
                    "url": cu,
                    "method": extract_payai_method(it),
                    "stratum": classify_stratum(host, accepts),
                    "catalog_accepts": accepts,
                }

        pools: dict[str, list[dict[str, Any]]] = {k: [] for k in STRATA_QUOTAS}
        for entry in by_host.values():
            pools[entry["stratum"]].append(entry)

        selected: list[dict[str, Any]] = list(REFERENCE_LANDMARKS)
        for stratum, quota in STRATA_QUOTAS.items():
            ordered = sorted(
                pools[stratum],
                key=lambda e: hashlib.sha256(f"{SAMPLE_SEED}:{stratum}:{e['host']}".encode("utf-8")).hexdigest(),
            )
            selected.extend(ordered[:quota])

        # 2) Execute bounded live probes
        sem_probe = asyncio.Semaphore(concurrency)
        results = list(await asyncio.gather(*(probe_single_host(client, sem_probe, t) for t in selected)))

    elapsed_s = round(time.monotonic() - t_start, 2)

    # Aggregate statistics
    status_counts = Counter(r["status_bucket"] for r in results)
    http_code_counts = Counter(str(r["status_code"]) for r in results if r["status_code"] is not None)
    strata_counts = Counter(r["stratum"] for r in results)

    r402 = [r for r in results if r["status_bucket"] == "402"]
    carriers = Counter((r["x402"]["carrier"] if r["x402"] else "neither") for r in r402)
    versions = Counter(str(r["x402"]["x402_version"] if r["x402"] else None) for r in r402)
    bazaar_present_402 = sum(1 for r in r402 if r["x402"] and r["x402"]["has_bazaar_extension"])
    header_decode_ok_count = sum(1 for r in r402 if r["x402"] and r["x402"]["header_decode_ok"])
    header_raw_count = sum(1 for r in r402 if r["x402"] and r["x402"]["header_raw_present"])

    # Schema validity at endpoint (402) level and accept entry level
    valid_accepts_endpoints = 0
    all_accepts: list[dict[str, Any]] = []
    for r in r402:
        x = r["x402"]
        if not x or not x["accepts"]:
            continue
        acc = x["accepts"]
        all_accepts.extend(acc)
        if any(a["scheme_valid"] and a["payto_valid"] and a["amount_valid"] and a["asset_present"] for a in acc):
            valid_accepts_endpoints += 1

    network_buckets = Counter(a["network_bucket"] for a in all_accepts)
    raw_networks = Counter(str(a["network"] or "missing") for a in all_accepts)
    caip2_count = sum(1 for a in all_accepts if a["is_caip2"])
    payto_valid_count = sum(1 for a in all_accepts if a["payto_valid"])
    payto_kinds = Counter(a["payto_kind"] for a in all_accepts)
    amount_valid_count = sum(1 for a in all_accepts if a["amount_valid"])
    scheme_valid_count = sum(1 for a in all_accepts if a["scheme_valid"])
    zero_amount_count = sum(1 for a in all_accepts if a["is_zero_amount"])

    paid_usd = sorted(
        a["usd_amount"]
        for a in all_accepts
        if a["usd_amount"] is not None and a["usd_amount"] > 0
    )
    price_stats = {
        "paid_usdc_accepts": len(paid_usd),
        "zero_amount_accepts": zero_amount_count,
        "min_usd": round(paid_usd[0], 6) if paid_usd else None,
        "p25_usd": round(percentile(paid_usd, 25), 6) if paid_usd else None,
        "median_usd": round(percentile(paid_usd, 50), 6) if paid_usd else None,
        "p75_usd": round(percentile(paid_usd, 75), 6) if paid_usd else None,
        "p90_usd": round(percentile(paid_usd, 90), 6) if paid_usd else None,
        "max_usd": round(paid_usd[-1], 6) if paid_usd else None,
    }

    wk_counts = Counter(r["well_known_x402_status"] for r in results)
    wk_valid_json_rate = round(100.0 * wk_counts.get("200_valid_json", 0) / len(results), 2) if results else 0.0
    wk_402_valid_json_rate = (
        round(100.0 * sum(1 for r in r402 if r["well_known_x402_status"] == "200_valid_json") / len(r402), 2)
        if r402 else 0.0
    )

    gate_counts = Counter(r["gate_verdict"] for r in results)
    gate_reason_counts = Counter()
    for r in results:
        for reason in r["gate_reasons"]:
            gate_reason_counts[reason] += 1

    ttfb_402 = sorted(float(r["ttfb_ms"]) for r in r402 if r["ttfb_ms"] is not None)
    total_402 = sorted(float(r["total_ms"]) for r in r402 if r["total_ms"] is not None)

    # Stratum breakdown
    stratum_summary: dict[str, Any] = {}
    for st in sorted(strata_counts.keys()):
        sub = [r for r in results if r["stratum"] == st]
        sub_402 = [r for r in sub if r["status_bucket"] == "402"]
        sub_gate = Counter(r["gate_verdict"] for r in sub)
        stratum_summary[st] = {
            "total": len(sub),
            "http_402": len(sub_402),
            "http_402_pct": round(100.0 * len(sub_402) / len(sub), 1) if sub else 0.0,
            "pass": sub_gate.get("PASS", 0),
            "caution": sub_gate.get("CAUTION", 0),
            "block": sub_gate.get("BLOCK", 0),
        }

    report = {
        "schema": "m2m-atlas.x402-hygiene.v1",
        "generated_at_utc": utc_now_iso(),
        "spend_usd": 0.0,
        "elapsed_seconds": elapsed_s,
        "probe_config": {
            "user_agent": USER_AGENT,
            "timeout_seconds": timeout_s,
            "concurrency": concurrency,
            "follow_redirects": False,
            "ssrf_guard": "scheme_http_https + blocked_local_hostnames + preconnect_dns_public_ip_check",
            "sample_seed": SAMPLE_SEED,
            "strata_quotas": STRATA_QUOTAS,
            "reference_landmarks_included": len(REFERENCE_LANDMARKS),
        },
        "catalog_context": {
            "source": PAYAI_URL,
            "reported_total": reported_total,
            "fetched_items": len(items),
            "distinct_hosts_total": len(by_host),
            "pool_sizes_by_stratum": {k: len(v) for k, v in pools.items()},
        },
        "sample_size": len(results),
        "strata_counts": dict(strata_counts),
        "reachability_status": dict(status_counts),
        "http_status_codes": dict(http_code_counts),
        "x402_protocol_402_only": {
            "total_402_responses": len(r402),
            "carriers": dict(carriers),
            "versions": dict(versions),
            "header_raw_present_count": header_raw_count,
            "header_decode_ok_count": header_decode_ok_count,
            "bazaar_extension_present_count": bazaar_present_402,
            "endpoints_with_valid_accepts": valid_accepts_endpoints,
        },
        "accepts_schema_validity": {
            "total_accepts_entries": len(all_accepts),
            "scheme_valid_count": scheme_valid_count,
            "caip2_network_count": caip2_count,
            "legacy_network_count": len(all_accepts) - caip2_count,
            "payto_valid_count": payto_valid_count,
            "payto_kinds": dict(payto_kinds),
            "amount_valid_count": amount_valid_count,
            "network_buckets": dict(network_buckets),
            "top_raw_networks": dict(raw_networks.most_common(12)),
            "price_distribution_usd": price_stats,
        },
        "discovery_parity_well_known_x402": {
            "checked_hosts": len(results),
            "outcomes": dict(wk_counts),
            "valid_json_rate_pct": wk_valid_json_rate,
            "valid_json_rate_among_402_pct": wk_402_valid_json_rate,
        },
        "prepay_gate_simulation": {
            "verdicts": dict(gate_counts),
            "verdict_pct": {
                k: round(100.0 * gate_counts.get(k, 0) / len(results), 2)
                for k in ("PASS", "CAUTION", "BLOCK")
            },
            "reason_frequencies": dict(gate_reason_counts.most_common()),
        },
        "latency_402_ms": {
            "count": len(ttfb_402),
            "ttfb_p50": round(percentile(ttfb_402, 50), 1) if ttfb_402 else None,
            "ttfb_p90": round(percentile(ttfb_402, 90), 1) if ttfb_402 else None,
            "ttfb_p99": round(percentile(ttfb_402, 99), 1) if ttfb_402 else None,
            "ttfb_min": round(ttfb_402[0], 1) if ttfb_402 else None,
            "ttfb_max": round(ttfb_402[-1], 1) if ttfb_402 else None,
            "total_p50": round(percentile(total_402, 50), 1) if total_402 else None,
            "total_p90": round(percentile(total_402, 90), 1) if total_402 else None,
            "total_p99": round(percentile(total_402, 99), 1) if total_402 else None,
        },
        "stratum_breakdown": stratum_summary,
        "hosts_anonymized": results,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Live x402 payment-header hygiene prober ($0.00 spend)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--concurrency", type=int, default=12)
    args = parser.parse_args()

    rep = asyncio.run(run_study(args.out, timeout_s=args.timeout, concurrency=args.concurrency))
    summary = {
        "out": str(args.out),
        "elapsed_seconds": rep["elapsed_seconds"],
        "sample_size": rep["sample_size"],
        "reachability_status": rep["reachability_status"],
        "x402_protocol_402_only": rep["x402_protocol_402_only"],
        "accepts_schema_validity": rep["accepts_schema_validity"],
        "discovery_parity_well_known_x402": rep["discovery_parity_well_known_x402"],
        "prepay_gate_simulation": rep["prepay_gate_simulation"],
        "latency_402_ms": rep["latency_402_ms"],
        "stratum_breakdown": rep["stratum_breakdown"],
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
