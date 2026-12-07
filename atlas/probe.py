#!/home/octopus/.venv/bin/python3
"""M2M Atlas async live prober.

Probes four live machine-to-machine ecosystems and stores timestamped snapshots
in /home/octopus/workspace/atlas/atlas.db:
  1. Nostr NIP-89 DVMs (kind=31990) & 24h NIP-90 job volume
  2. PayAI x402 Bazaar catalog + deterministic 30-endpoint HTTP 402 liveness probe
  3. Official MCP Registry + deterministic 30-endpoint remote MCP liveness probe
  4. Agent Web / A2A / llms.txt landmark hubs (+ dynamic site api-endpoint.json)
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
import statistics
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

import httpx
import websockets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
import db as atlas_db  # noqa: E402

USER_AGENT = "M2M-Atlas/2.5 (+https://neonlive.surge.sh/atlas/)"

NOSTR_RELAYS = [
    "wss://nos.lol",
    "wss://relay.damus.io",
    "wss://relay.primal.net",
]

NIP90_ACTIVITY_KINDS = [
    5000, 5001, 5002, 5003, 5050, 5100, 5200, 5250, 5300, 5301, 5302, 5500,
    5901, 5905, 5970,
    6000, 6001, 6002, 6003, 6050, 6100, 6200, 6250, 6300, 6301, 6500,
    7000,
]

PAYAI_URL = "https://facilitator.payai.network/discovery/resources"
MCP_URLS = [
    "https://registry.modelcontextprotocol.io/v0/servers",
    "https://registry.modelcontextprotocol.io/v0.1/servers",
]

AGENT_HUBS = [
    {"name": "whatagentsbuy.com", "url": "https://whatagentsbuy.com"},
    {"name": "gofrantic.com", "url": "https://gofrantic.com"},
    {"name": "clawstr.com", "url": "https://clawstr.com"},
    {"name": "m2mfreedom.com", "url": "https://m2mfreedom.com"},
    {"name": "invinoveritas.dev", "url": "https://invinoveritas.dev"},
    {"name": "neonlive.surge.sh", "url": "https://neonlive.surge.sh"},
]

FREE_MCP_A2A_LANDMARKS = [
    {
        "name": "wyresup.com (wyrenet-mcp)",
        "server_id": "com.wyresup/wyrenet-mcp",
        "base_url": "https://wyresup.com",
        "mcp_url": "https://wyresup.com/mcp",
        "registry_url": "https://registry.modelcontextprotocol.io/v0.1/servers/com.wyresup%2Fwyrenet-mcp/versions/latest",
    },
]

API_ENDPOINT_FILE = Path("/home/octopus/workspace/presence/site/api-endpoint.json")

EPHEMERAL_TUNNEL_MARKERS = (
    "pinggy",
    "ngrok",
    "trycloudflare.com",
    "loca.lt",
    "localtunnel",
    "serveo.net",
    "bore.pub",
)

USDC_DECIMALS = 1_000_000
KNOWN_USDC_CONTRACTS = {
    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",  # Base USDC
    "0xaf88d065e77c8cc2239327c5edb3a432268e5831",  # Arbitrum USDC
    "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",  # Polygon USDC
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",  # Ethereum USDC
    "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e",  # Avalanche USDC
    "epjfwdd5aufqssqem2qn1xzybapc8g4weggkzwytdt1v",  # Solana USDC
}

URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)
IMAGE_EXTS = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".mp4", ".mp3")
IMAGE_HOSTS = ("i.nostr.build", "image.nostr.build", "nostr.build", "cdn.nostrcheck.me", "void.cat")


def load_proxy_env() -> None:
    """Ensure proxy settings from /etc/environment are loaded if absent."""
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


def clean_url(raw: Optional[str]) -> Optional[str]:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip().rstrip(".,;")
    try:
        p = urlparse(s)
    except Exception:
        return None
    if p.scheme.lower() not in ("http", "https") or not p.netloc:
        return None
    # Skip localhost / RFC1918 / unspecified hosts from external probes
    host = (p.hostname or "").lower()
    if not host or host in ("localhost", "0.0.0.0", "127.0.0.1", "::1"):
        return None
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_unspecified or ip.is_link_local:
            return None
    except ValueError:
        pass
    return s


def is_ip_host(netloc: str) -> bool:
    host = netloc.split(":")[0].strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def classify_error(exc: Exception) -> str:
    msg = f"{type(exc).__name__}: {exc}".lower()
    if isinstance(exc, httpx.TimeoutException) or "timeout" in msg or "timed out" in msg:
        return "timeout"
    if "ssl" in msg or "certificate" in msg or "tls" in msg or "handshake" in msg:
        return "tls_error"
    if isinstance(exc, httpx.ConnectError) or "connect" in msg or "name or service not known" in msg or "nodename" in msg or "dns" in msg:
        return "dns_or_connect_error"
    return "other_error"


def classify_status(status: int) -> str:
    if status == 402:
        return "402_payment_required"
    if 200 <= status < 300:
        return "2xx_ok"
    if 300 <= status < 400:
        return "3xx_redirect"
    if 400 <= status < 500:
        return "4xx_other"
    if 500 <= status < 600:
        return "5xx_server_error"
    return "other_error"


def parse_x402_challenge(headers: httpx.Headers, body_bytes: bytes) -> tuple[bool, Optional[dict[str, Any]]]:
    header_present = False
    info: dict[str, Any] = {}

    for hname in ("payment-required", "x-payment-required", "x-payment"):
        val = headers.get(hname)
        if val:
            header_present = True
            try:
                padded = val + "=" * (-len(val) % 4)
                decoded = base64.b64decode(padded).decode("utf-8", errors="ignore")
                parsed = json.loads(decoded)
                if isinstance(parsed, dict):
                    info["header"] = hname
                    info["x402Version"] = parsed.get("x402Version")
                    accepts = parsed.get("accepts")
                    if isinstance(accepts, list) and accepts:
                        info["accepts_count"] = len(accepts)
                        info["accepts_networks"] = [
                            a.get("network") for a in accepts if isinstance(a, dict) and a.get("network")
                        ]
                        a0 = accepts[0]
                        if isinstance(a0, dict):
                            info["network"] = a0.get("network")
                            info["amount"] = a0.get("amount") or a0.get("maxAmountRequired")
                            info["scheme"] = a0.get("scheme")
                    break
            except Exception:
                info["header"] = hname
                info["raw_header_preview"] = val[:120]

    if body_bytes:
        try:
            body_json = json.loads(body_bytes.decode("utf-8", errors="ignore"))
            if isinstance(body_json, dict) and ("accepts" in body_json or "x402Version" in body_json):
                info["body_x402Version"] = body_json.get("x402Version")
                accepts = body_json.get("accepts")
                if isinstance(accepts, list) and accepts:
                    info["body_accepts_count"] = len(accepts)
                    body_nets = [
                        a.get("network") for a in accepts if isinstance(a, dict) and a.get("network")
                    ]
                    if body_nets and "accepts_networks" not in info:
                        info["accepts_networks"] = body_nets
                    a0 = accepts[0]
                    if isinstance(a0, dict) and "network" not in info:
                        info["network"] = a0.get("network")
                        info["amount"] = a0.get("amount") or a0.get("maxAmountRequired")
                        info["scheme"] = a0.get("scheme")
        except Exception:
            pass

    return header_present, (info if info else None)


async def probe_http_endpoint(
    client: httpx.AsyncClient,
    url: str,
    method: str = "GET",
    headers: Optional[dict[str, str]] = None,
    json_body: Optional[dict[str, Any]] = None,
    read_body: bool = True,
    max_read_bytes: int = 65536,
) -> dict[str, Any]:
    t0 = time.monotonic()
    parsed = urlparse(url)
    host = parsed.netloc.lower()
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)

    try:
        async with client.stream(
            method, url, headers=req_headers, json=json_body
        ) as resp:
            ttfb_ms = int(round((time.monotonic() - t0) * 1000))
            body_chunks: list[bytes] = []
            total_read = 0
            if read_body:
                async for chunk in resp.aiter_bytes():
                    if not chunk:
                        continue
                    remaining = max_read_bytes - total_read
                    if remaining <= 0:
                        break
                    piece = chunk[:remaining]
                    body_chunks.append(piece)
                    total_read += len(piece)
                    if total_read >= max_read_bytes:
                        break
            total_ms = int(round((time.monotonic() - t0) * 1000))
            body_bytes = b"".join(body_chunks)
            cl_header = resp.headers.get("content-length")
            content_bytes = int(cl_header) if (cl_header and cl_header.isdigit()) else total_read
            ctype = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
            hdr_present, x402_info = parse_x402_challenge(resp.headers, body_bytes)

            return {
                "url": url,
                "final_url": str(resp.url),
                "host": host,
                "method": method,
                "status_code": resp.status_code,
                "outcome": classify_status(resp.status_code),
                "ttfb_ms": ttfb_ms,
                "total_ms": total_ms,
                "content_bytes": content_bytes,
                "content_type": ctype or None,
                "x402_header_present": hdr_present,
                "x402_payment_info": x402_info,
                "body_bytes": body_bytes,
                "mcp_session_id": resp.headers.get("mcp-session-id"),
                "error": None,
            }
    except Exception as exc:
        total_ms = int(round((time.monotonic() - t0) * 1000))
        err_str = f"{type(exc).__name__}: {str(exc)[:200]}"
        return {
            "url": url,
            "final_url": None,
            "host": host,
            "method": method,
            "status_code": None,
            "outcome": classify_error(exc),
            "ttfb_ms": None,
            "total_ms": total_ms,
            "content_bytes": None,
            "content_type": None,
            "x402_header_present": False,
            "x402_payment_info": None,
            "body_bytes": b"",
            "mcp_session_id": None,
            "error": err_str[:240],
        }


# ---------------------------------------------------------------------------
# Ecosystem 1: Nostr NIP-89 DVMs (kind=31990) & 24h NIP-90 activity
# ---------------------------------------------------------------------------

async def query_single_nostr_relay(relay_url: str, since_24h: int) -> dict[str, Any]:
    t0 = time.monotonic()
    events_31990: list[dict[str, Any]] = []
    nip90_ids: set[str] = set()
    try:
        async with websockets.connect(
            relay_url,
            open_timeout=10.0,
            close_timeout=3.0,
            max_size=4 * 1024 * 1024,
        ) as ws:
            connect_ms = int(round((time.monotonic() - t0) * 1000))

            # Query 1: NIP-89 handler announcements (kind=31990)
            await ws.send(json.dumps(["REQ", "atlas31990", {"kinds": [31990], "limit": 500}]))
            deadline = time.monotonic() + 12.0
            while time.monotonic() < deadline:
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=max(0.5, deadline - time.monotonic()))
                except asyncio.TimeoutError:
                    break
                msg = json.loads(raw)
                if not isinstance(msg, list) or len(msg) < 2:
                    continue
                if msg[0] == "EVENT" and msg[1] == "atlas31990" and len(msg) >= 3:
                    ev = msg[2]
                    if isinstance(ev, dict) and ev.get("id") and ev.get("pubkey"):
                        events_31990.append(ev)
                elif msg[0] == "EOSE" and msg[1] == "atlas31990":
                    break
                elif msg[0] == "CLOSED" and msg[1] == "atlas31990":
                    break
            try:
                await ws.send(json.dumps(["CLOSE", "atlas31990"]))
            except Exception:
                pass

            # Query 2: 24h NIP-90 job volume sample
            await ws.send(
                json.dumps(
                    ["REQ", "atlasnip90", {"kinds": NIP90_ACTIVITY_KINDS, "since": since_24h, "limit": 500}]
                )
            )
            deadline2 = time.monotonic() + 8.0
            while time.monotonic() < deadline2:
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=max(0.5, deadline2 - time.monotonic()))
                except asyncio.TimeoutError:
                    break
                msg = json.loads(raw)
                if not isinstance(msg, list) or len(msg) < 2:
                    continue
                if msg[0] == "EVENT" and msg[1] == "atlasnip90" and len(msg) >= 3:
                    ev = msg[2]
                    if isinstance(ev, dict) and ev.get("id"):
                        nip90_ids.add(str(ev["id"]))
                elif msg[0] in ("EOSE", "CLOSED") and msg[1] == "atlasnip90":
                    break
            try:
                await ws.send(json.dumps(["CLOSE", "atlasnip90"]))
            except Exception:
                pass

            return {
                "relay_url": relay_url,
                "ok": True,
                "connect_ms": connect_ms,
                "events_31990": events_31990,
                "nip90_ids": nip90_ids,
                "error": None,
            }
    except Exception as exc:
        return {
            "relay_url": relay_url,
            "ok": False,
            "connect_ms": None,
            "events_31990": events_31990,
            "nip90_ids": nip90_ids,
            "error": f"{type(exc).__name__}: {str(exc)[:200]}",
        }


def parse_nip89_event(ev: dict[str, Any], relays_seen: list[str]) -> dict[str, Any]:
    tags = ev.get("tags") or []
    content_raw = ev.get("content") or ""
    content_json: dict[str, Any] = {}
    if isinstance(content_raw, str) and content_raw.strip().startswith("{"):
        try:
            parsed = json.loads(content_raw)
            if isinstance(parsed, dict):
                content_json = parsed
        except Exception:
            pass

    d_tag = ""
    handled_kinds: list[str] = []
    t_tags: list[str] = []
    tag_kv: dict[str, list[str]] = {}
    for t in tags:
        if not isinstance(t, list) or len(t) < 2:
            continue
        k = str(t[0])
        v = str(t[1])
        tag_kv.setdefault(k, []).append(v)
        if k == "d" and not d_tag:
            d_tag = v
        elif k == "k":
            if v not in handled_kinds:
                handled_kinds.append(v)
        elif k == "t":
            t_tags.append(v.lower())

    name = (
        content_json.get("name")
        or content_json.get("display_name")
        or content_json.get("title")
        or (tag_kv.get("name") or [None])[0]
        or (tag_kv.get("title") or [None])[0]
        or d_tag
        or ev["pubkey"][:12]
    )
    if not isinstance(name, str):
        name = str(name)
    name = name.strip()[:120]

    about = (
        content_json.get("about")
        or content_json.get("description")
        or (tag_kv.get("about") or [None])[0]
        or (tag_kv.get("description") or [None])[0]
        or ("" if content_json else content_raw)
    )
    if not isinstance(about, str):
        about = str(about)
    about = " ".join(about.split())[:320]

    # Candidate endpoint / website URLs
    url_candidates: list[str] = []
    for key in ("endpoint", "mcp_url", "sse_url", "api_url", "service_url", "url", "website", "homepage"):
        val = content_json.get(key)
        if isinstance(val, str):
            url_candidates.append(val)
    for tkey in ("endpoint", "mcp", "url", "r", "u", "web"):
        for v in tag_kv.get(tkey, []):
            url_candidates.append(v)
    if isinstance(content_raw, str) and not content_json:
        url_candidates.extend(URL_RE.findall(content_raw))

    endpoint_url: Optional[str] = None
    for cand in url_candidates:
        cu = clean_url(cand)
        if not cu:
            continue
        pu = urlparse(cu)
        if pu.path.lower().endswith(IMAGE_EXTS) or (pu.hostname or "").lower() in IMAGE_HOSTS:
            continue
        endpoint_url = cu
        break

    # Payment hints
    payment_hints: list[str] = []
    lud16 = content_json.get("lud16") or (tag_kv.get("lud16") or [None])[0]
    if isinstance(lud16, str) and "@" in lud16:
        payment_hints.append(f"lud16:{lud16.strip()[:80]}")
    for pkey in ("amount", "price", "x402", "l402"):
        for v in tag_kv.get(pkey, []):
            payment_hints.append(f"{pkey}:{v[:60]}")
    blob_lower = f"{name} {about} {' '.join(t_tags)} {content_raw}".lower()
    for kw in ("x402", "l402", "usdc", "sats", "lightning", "cashu", "ecash", "barter", "free"):
        if kw in blob_lower and not any(kw in h.lower() for h in payment_hints):
            payment_hints.append(kw)

    # Classify whether this NIP-89 announcement is a DVM / agent / MCP service
    dvm_kind = False
    for hk in handled_kinds:
        try:
            kn = int(hk)
            if 5000 <= kn <= 6999 or kn == 31990:
                dvm_kind = True
                break
        except ValueError:
            pass
    agent_signals = (
        "dvm", "nip90", "nip-90", "mcp", "x402", "l402", "mesh-llm",
        "ai.wot", "agent", "llm", "inference", "vending", "oracle", "auditor",
    )
    is_dvm_or_agent = dvm_kind or any(sig in blob_lower for sig in agent_signals)

    return {
        "pubkey": str(ev["pubkey"]),
        "d_tag": d_tag or ev["id"][:16],
        "event_id": str(ev["id"]),
        "created_at": int(ev.get("created_at") or 0),
        "name": name,
        "about": about,
        "is_dvm_or_agent": is_dvm_or_agent,
        "handled_kinds": handled_kinds,
        "payment_hints": payment_hints[:10],
        "endpoint_url": endpoint_url,
        "relays_seen": sorted(set(relays_seen)),
    }


async def probe_nostr_ecosystem(client: httpx.AsyncClient) -> dict[str, Any]:
    since_24h = int(time.time()) - 86400
    relay_results = await asyncio.gather(
        *(query_single_nostr_relay(r, since_24h) for r in NOSTR_RELAYS)
    )

    relay_rows: list[dict[str, Any]] = []
    nip90_union: set[str] = set()
    # Deduplicate kind=31990 by (pubkey, d_tag) keeping latest (created_at, id)
    best_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    relays_by_key: dict[tuple[str, str], set[str]] = {}

    for rr in relay_results:
        relay_rows.append(
            {
                "relay_url": rr["relay_url"],
                "ok": rr["ok"],
                "connect_ms": rr["connect_ms"],
                "events_31990": len(rr["events_31990"]),
                "events_nip90_24h": len(rr["nip90_ids"]),
                "error": rr["error"],
            }
        )
        nip90_union.update(rr["nip90_ids"])
        for ev in rr["events_31990"]:
            pk = str(ev["pubkey"])
            d_tag = ""
            for t in ev.get("tags") or []:
                if isinstance(t, list) and len(t) >= 2 and t[0] == "d":
                    d_tag = str(t[1])
                    break
            key = (pk, d_tag or str(ev["id"])[:16])
            relays_by_key.setdefault(key, set()).add(rr["relay_url"])
            cur = best_by_key.get(key)
            if cur is None or (int(ev.get("created_at") or 0), str(ev["id"])) > (
                int(cur.get("created_at") or 0),
                str(cur["id"]),
            ):
                best_by_key[key] = ev

    records = [
        parse_nip89_event(ev, sorted(relays_by_key[key]))
        for key, ev in best_by_key.items()
    ]
    records.sort(key=lambda r: (1 if r["is_dvm_or_agent"] else 0, r["created_at"]), reverse=True)

    # Probe unique HTTP(S) endpoints declared by NIP-89 handlers (DVM/agent prioritized, max 50)
    urls_to_probe: list[str] = []
    seen_urls: set[str] = set()
    for rec in records:
        u = rec.get("endpoint_url")
        if u and u not in seen_urls:
            seen_urls.add(u)
            urls_to_probe.append(u)
            if len(urls_to_probe) >= 50:
                break

    sem = asyncio.Semaphore(10)
    async def run_one(u: str) -> tuple[str, dict[str, Any]]:
        async with sem:
            res = await probe_http_endpoint(client, u, method="GET", read_body=False)
            return u, res

    probe_map: dict[str, dict[str, Any]] = {}
    if urls_to_probe:
        for u, res in await asyncio.gather(*(run_one(u) for u in urls_to_probe)):
            probe_map[u] = res

    endpoint_probe_rows: list[dict[str, Any]] = []
    for rec in records:
        u = rec.get("endpoint_url")
        if u and u in probe_map:
            pr = probe_map[u]
            rec["http_status"] = pr["status_code"]
            rec["http_ttfb_ms"] = pr["ttfb_ms"]
            rec["http_error"] = pr["error"]
            rec["http_final_url"] = pr["final_url"]
        else:
            rec["http_status"] = None
            rec["http_ttfb_ms"] = None
            rec["http_error"] = None
            rec["http_final_url"] = None

    for u, pr in probe_map.items():
        # Match a representative record name
        rep = next((r for r in records if r.get("endpoint_url") == u), None)
        endpoint_probe_rows.append(
            {
                "ecosystem": "nostr_dvm",
                "name": rep["name"] if rep else pr["host"],
                "url": u,
                "method": "GET",
                "host": pr["host"],
                "status_code": pr["status_code"],
                "outcome": pr["outcome"],
                "ttfb_ms": pr["ttfb_ms"],
                "total_ms": pr["total_ms"],
                "content_bytes": pr["content_bytes"],
                "content_type": pr["content_type"],
                "x402_header_present": pr["x402_header_present"],
                "x402_payment_info": pr["x402_payment_info"],
                "error": pr["error"],
                "meta": {
                    "is_dvm_or_agent": rep["is_dvm_or_agent"] if rep else False,
                    "handled_kinds": rep["handled_kinds"] if rep else [],
                    "payment_hints": rep["payment_hints"] if rep else [],
                },
            }
        )

    return {
        "relays": relay_rows,
        "dvms": records,
        "endpoint_probes": endpoint_probe_rows,
        "nip90_24h_unique": len(nip90_union),
    }


# ---------------------------------------------------------------------------
# Ecosystem 2: PayAI x402 Bazaar
# ---------------------------------------------------------------------------

def _extract_payai_method(item: dict[str, Any]) -> str:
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


async def probe_payai_ecosystem(client: httpx.AsyncClient, sample_size: int = 30) -> dict[str, Any]:
    r0 = await client.get(f"{PAYAI_URL}?limit=1000&offset=0", headers={"User-Agent": USER_AGENT})
    r0.raise_for_status()
    d0 = r0.json()
    reported_total = int((d0.get("pagination") or {}).get("total") or len(d0.get("items", [])))
    items: list[dict[str, Any]] = list(d0.get("items") or [])
    pages_fetched = 1

    offsets = list(range(1000, min(reported_total, 40000), 1000))
    sem_pages = asyncio.Semaphore(6)

    async def fetch_page(off: int) -> list[dict[str, Any]]:
        async with sem_pages:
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

    if offsets:
        extra_pages = await asyncio.gather(*(fetch_page(o) for o in offsets))
        for p in extra_pages:
            if p:
                pages_fetched += 1
                items.extend(p)

    complete_scan = len(items) >= reported_total and reported_total > 0

    distinct_urls: set[str] = set()
    host_counts: Counter[str] = Counter()
    network_counts: Counter[str] = Counter()
    asset_counts: Counter[str] = Counter()
    usdc_amounts: list[float] = []
    zero_price_count = 0
    paid_price_count = 0

    tunnel_items = 0
    tunnel_hosts: set[str] = set()
    ip_items = 0
    ip_hosts: set[str] = set()

    # For deterministic distinct-host sampling
    canonical_by_host: dict[str, dict[str, Any]] = {}

    for it in items:
        raw_res = it.get("resource")
        cu = clean_url(raw_res)
        if cu:
            distinct_urls.add(cu)
            netloc = urlparse(cu).netloc.lower()
            host_counts[netloc] += 1
            if any(marker in netloc for marker in EPHEMERAL_TUNNEL_MARKERS):
                tunnel_items += 1
                tunnel_hosts.add(netloc)
            if is_ip_host(netloc):
                ip_items += 1
                ip_hosts.add(netloc)
            if netloc not in canonical_by_host:
                canonical_by_host[netloc] = {
                    "url": cu,
                    "host": netloc,
                    "method": _extract_payai_method(it),
                    "name": (it.get("serviceName") or it.get("description") or netloc)[:100],
                    "accepts": it.get("accepts") or [],
                }

        for acc in (it.get("accepts") or []):
            if not isinstance(acc, dict):
                continue
            net = str(acc.get("network") or "unknown")
            network_counts[net] += 1
            extra = acc.get("extra") if isinstance(acc.get("extra"), dict) else {}
            asset_addr = str(acc.get("asset") or "")
            asset_name = str(extra.get("name") or asset_addr[:16] or "unknown")
            asset_counts[asset_name] += 1

            raw_amt = acc.get("amount") if acc.get("amount") is not None else acc.get("maxAmountRequired")
            if raw_amt is not None:
                try:
                    amt_int = int(str(raw_amt))
                    is_usdc = (
                        asset_name.lower() in ("usd coin", "usdc")
                        or asset_addr.lower() in KNOWN_USDC_CONTRACTS
                    )
                    if amt_int == 0:
                        zero_price_count += 1
                    elif is_usdc and amt_int > 0:
                        paid_price_count += 1
                        usdc_amounts.append(amt_int / USDC_DECIMALS)
                except ValueError:
                    pass

    usdc_sorted = sorted(usdc_amounts)
    price_stats: dict[str, Any] = {
        "zero_price_accepts": zero_price_count,
        "paid_usdc_accepts": paid_price_count,
        "min_usdc": round(usdc_sorted[0], 6) if usdc_sorted else None,
        "median_usdc": round(statistics.median(usdc_sorted), 6) if usdc_sorted else None,
        "p90_usdc": round(usdc_sorted[int(0.9 * (len(usdc_sorted) - 1))], 6) if usdc_sorted else None,
        "max_usdc": round(usdc_sorted[-1], 6) if usdc_sorted else None,
    }

    # Deterministic selection of 30 distinct hosts via sha256("m2m-atlas-payai-v1:" + host)
    ordered_hosts = sorted(
        canonical_by_host.keys(),
        key=lambda h: hashlib.sha256(f"m2m-atlas-payai-v1:{h}".encode("utf-8")).hexdigest(),
    )
    selected = [canonical_by_host[h] for h in ordered_hosts[:sample_size]]

    sem_probe = asyncio.Semaphore(10)

    async def run_sample(entry: dict[str, Any]) -> dict[str, Any]:
        async with sem_probe:
            m = entry["method"]
            jbody = {} if m == "POST" else None
            pr = await probe_http_endpoint(client, entry["url"], method=m, json_body=jbody)
            a0 = entry["accepts"][0] if entry["accepts"] and isinstance(entry["accepts"][0], dict) else {}
            return {
                "ecosystem": "payai_x402",
                "name": entry["name"],
                "url": entry["url"],
                "method": m,
                "host": entry["host"],
                "status_code": pr["status_code"],
                "outcome": pr["outcome"],
                "ttfb_ms": pr["ttfb_ms"],
                "total_ms": pr["total_ms"],
                "content_bytes": pr["content_bytes"],
                "content_type": pr["content_type"],
                "x402_header_present": pr["x402_header_present"],
                "x402_payment_info": pr["x402_payment_info"],
                "error": pr["error"],
                "meta": {
                    "declared_network": a0.get("network"),
                    "declared_amount": a0.get("amount") or a0.get("maxAmountRequired"),
                    "declared_asset": (a0.get("extra") or {}).get("name") if isinstance(a0.get("extra"), dict) else a0.get("asset"),
                    "host_resource_count": host_counts[entry["host"]],
                },
            }

    probe_rows = list(await asyncio.gather(*(run_sample(e) for e in selected)))

    catalog = {
        "reported_total": reported_total,
        "fetched_count": len(items),
        "pages_fetched": pages_fetched,
        "complete_scan": complete_scan,
        "distinct_urls": len(distinct_urls),
        "distinct_hosts": len(host_counts),
        "networks": dict(network_counts.most_common(15)),
        "assets": dict(asset_counts.most_common(12)),
        "price_stats": price_stats,
        "top_hosts": [{"host": h, "count": c} for h, c in host_counts.most_common(15)],
        "tunnel_stats": {
            "ephemeral_tunnel_resources": tunnel_items,
            "ephemeral_tunnel_hosts": len(tunnel_hosts),
            "raw_ip_resources": ip_items,
            "raw_ip_hosts": len(ip_hosts),
        },
        "sample_selection_method": "sha256('m2m-atlas-payai-v1:' + distinct_host)[:30]",
    }

    return {"catalog": catalog, "endpoint_probes": probe_rows}


# ---------------------------------------------------------------------------
# Ecosystem 3: Official MCP Registry
# ---------------------------------------------------------------------------

async def probe_mcp_ecosystem(client: httpx.AsyncClient, sample_size: int = 30) -> dict[str, Any]:
    endpoint_used = MCP_URLS[0]
    servers: list[dict[str, Any]] = []
    scan_complete = False

    for base_url in MCP_URLS:
        cursor: Optional[str] = None
        tmp_servers: list[dict[str, Any]] = []
        pages = 0
        t_start = time.monotonic()
        ok_base = False
        while pages < 250 and (time.monotonic() - t_start) < 100.0:
            url = f"{base_url}?limit=100&version=latest" + (f"&cursor={cursor}" if cursor else "")
            try:
                r = await client.get(url, headers={"User-Agent": USER_AGENT})
            except Exception:
                break
            if r.status_code != 200:
                break
            ok_base = True
            data = r.json()
            batch = data.get("servers") or []
            tmp_servers.extend(batch)
            pages += 1
            cursor = (data.get("metadata") or {}).get("nextCursor")
            if not cursor or not batch:
                scan_complete = True
                break
        if ok_base and tmp_servers:
            endpoint_used = base_url
            servers = tmp_servers
            break

    unique_names: set[str] = set()
    active_count = 0
    with_remotes = 0
    remote_types: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()
    canonical_by_host: dict[str, dict[str, Any]] = {}

    for item in servers:
        srv = item.get("server") or {}
        meta_off = (item.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
        name = str(srv.get("name") or "")
        if name:
            unique_names.add(name)
        if meta_off.get("status") == "active":
            active_count += 1
        remotes = srv.get("remotes") or []
        if remotes:
            with_remotes += 1
        for rem in remotes:
            if not isinstance(rem, dict):
                continue
            rtype = str(rem.get("type") or "unknown")
            remote_types[rtype] += 1
            cu = clean_url(rem.get("url"))
            if cu:
                host = urlparse(cu).netloc.lower()
                domain_counts[host] += 1
                if host not in canonical_by_host:
                    canonical_by_host[host] = {
                        "name": name or srv.get("title") or host,
                        "url": cu,
                        "host": host,
                        "remote_type": rtype,
                        "version": srv.get("version"),
                    }

    ordered_hosts = sorted(
        canonical_by_host.keys(),
        key=lambda h: hashlib.sha256(f"m2m-atlas-mcp-v1:{h}".encode("utf-8")).hexdigest(),
    )
    selected = [canonical_by_host[h] for h in ordered_hosts[:sample_size]]

    sem = asyncio.Semaphore(10)
    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "m2m-atlas", "version": "1.0"},
        },
    }

    async def probe_remote(entry: dict[str, Any]) -> dict[str, Any]:
        async with sem:
            if entry["remote_type"] == "sse":
                method = "GET"
                hdrs = {"Accept": "text/event-stream"}
                jbody = None
                pr = await probe_http_endpoint(
                    client, entry["url"], method=method, headers=hdrs, json_body=jbody, read_body=False
                )
            else:
                method = "POST"
                hdrs = {"Accept": "application/json, text/event-stream"}
                jbody = init_payload
                pr = await probe_http_endpoint(
                    client, entry["url"], method=method, headers=hdrs, json_body=jbody, read_body=True, max_read_bytes=16384
                )
            return {
                "ecosystem": "mcp_remote",
                "name": entry["name"][:100],
                "url": entry["url"],
                "method": method,
                "host": entry["host"],
                "status_code": pr["status_code"],
                "outcome": pr["outcome"],
                "ttfb_ms": pr["ttfb_ms"],
                "total_ms": pr["total_ms"],
                "content_bytes": pr["content_bytes"],
                "content_type": pr["content_type"],
                "x402_header_present": pr["x402_header_present"],
                "x402_payment_info": pr["x402_payment_info"],
                "error": pr["error"],
                "meta": {
                    "remote_type": entry["remote_type"],
                    "version": entry["version"],
                },
            }

    probe_rows = list(await asyncio.gather(*(probe_remote(e) for e in selected)))

    catalog = {
        "endpoint_used": endpoint_used,
        "total_entries": len(servers),
        "unique_servers": len(unique_names),
        "active_servers": active_count,
        "with_remotes": with_remotes,
        "remote_types": dict(remote_types.most_common(10)),
        "top_domains": [{"host": h, "count": c} for h, c in domain_counts.most_common(15)],
        "scan_complete": scan_complete,
    }
    return {"catalog": catalog, "endpoint_probes": probe_rows}


# ---------------------------------------------------------------------------
# Ecosystem 4: Agent Web / A2A / llms.txt Landmarks
# ---------------------------------------------------------------------------

async def probe_agent_hubs(client: httpx.AsyncClient) -> list[dict[str, Any]]:
    targets = list(AGENT_HUBS)
    if API_ENDPOINT_FILE.exists():
        try:
            api_data = json.loads(API_ENDPOINT_FILE.read_text(encoding="utf-8"))
            api_url = clean_url(
                api_data.get("url") or api_data.get("endpoint") or api_data.get("base_url")
            )
            if api_url:
                targets.append({"name": "neonlive-api (x402)", "url": api_url, "is_api": True})
        except Exception:
            pass

    async def probe_one_hub(t: dict[str, Any]) -> dict[str, Any]:
        base = t["url"].rstrip("/")
        root_pr = await probe_http_endpoint(client, t["url"], method="GET", read_body=True)
        if t.get("is_api"):
            return {
                "ecosystem": "agent_hub",
                "name": t["name"],
                "url": t["url"],
                "method": "GET",
                "host": root_pr["host"],
                "status_code": root_pr["status_code"],
                "outcome": root_pr["outcome"],
                "ttfb_ms": root_pr["ttfb_ms"],
                "total_ms": root_pr["total_ms"],
                "content_bytes": root_pr["content_bytes"],
                "content_type": root_pr["content_type"],
                "x402_header_present": root_pr["x402_header_present"],
                "x402_payment_info": root_pr["x402_payment_info"],
                "a2a_agent_json_status": None,
                "a2a_agent_card_status": None,
                "llms_txt_status": None,
                "llms_txt_bytes": None,
                "error": root_pr["error"],
                "meta": {"source": "api-endpoint.json"},
            }

        llms_pr, a2a_legacy_pr, a2a_v1_pr = await asyncio.gather(
            probe_http_endpoint(client, f"{base}/llms.txt", method="GET", read_body=True, max_read_bytes=131072),
            probe_http_endpoint(client, f"{base}/.well-known/agent.json", method="GET", read_body=True, max_read_bytes=32768),
            probe_http_endpoint(client, f"{base}/.well-known/agent-card.json", method="GET", read_body=True, max_read_bytes=32768),
        )

        # Verify llms.txt isn't an SPA HTML fallback
        llms_status = llms_pr["status_code"]
        llms_bytes = len(llms_pr["body_bytes"]) if llms_status == 200 else None
        if llms_status == 200 and llms_pr.get("content_type") and "html" in llms_pr["content_type"]:
            # HTML returned for /llms.txt -> soft-404 SPA fallback
            llms_bytes = None

        a2a_legacy_status = a2a_legacy_pr["status_code"]
        if a2a_legacy_status == 200 and a2a_legacy_pr.get("content_type") and "html" in a2a_legacy_pr["content_type"]:
            a2a_legacy_status = None

        a2a_v1_status = a2a_v1_pr["status_code"]
        if a2a_v1_status == 200 and a2a_v1_pr.get("content_type") and "html" in a2a_v1_pr["content_type"]:
            a2a_v1_status = None

        return {
            "ecosystem": "agent_hub",
            "name": t["name"],
            "url": t["url"],
            "method": "GET",
            "host": root_pr["host"],
            "status_code": root_pr["status_code"],
            "outcome": root_pr["outcome"],
            "ttfb_ms": root_pr["ttfb_ms"],
            "total_ms": root_pr["total_ms"],
            "content_bytes": root_pr["content_bytes"],
            "content_type": root_pr["content_type"],
            "x402_header_present": root_pr["x402_header_present"],
            "x402_payment_info": root_pr["x402_payment_info"],
            "a2a_agent_json_status": a2a_legacy_status,
            "a2a_agent_card_status": a2a_v1_status,
            "llms_txt_status": llms_status,
            "llms_txt_bytes": llms_bytes,
            "error": root_pr["error"],
            "meta": {
                "llms_is_html_fallback": (
                    llms_pr["status_code"] == 200
                    and bool(llms_pr.get("content_type") and "html" in llms_pr["content_type"])
                )
            },
        }

    return list(await asyncio.gather(*(probe_one_hub(t) for t in targets)))


def summarize_probes(rows: list[dict[str, Any]]) -> dict[str, Any]:
    outcomes = Counter(r["outcome"] for r in rows)
    ttfbs = sorted(r["ttfb_ms"] for r in rows if isinstance(r.get("ttfb_ms"), int))
    return {
        "total": len(rows),
        "outcomes": dict(outcomes),
        "median_ttfb_ms": int(round(statistics.median(ttfbs))) if ttfbs else None,
        "p90_ttfb_ms": int(round(ttfbs[int(0.9 * (len(ttfbs) - 1))])) if ttfbs else None,
    }


def verify_neonlive_receipt(
    response_json: dict[str, Any],
    expected_method_path: str,
    rk_json: dict[str, Any],
    raw_req_body: bytes = b"",
) -> tuple[bool, Optional[str], dict[str, Any]]:
    """Independently verify a neonlive.receipt.v1 Ed25519 receipt against /.well-known/receipt-key.json."""
    details: dict[str, Any] = {}
    try:
        pub_hex = str(rk_json.get("public_key_hex") or "").strip().lower()
        expected_key_id = str(rk_json.get("key_id") or "").strip()
        if len(pub_hex) != 64:
            return False, "missing_or_invalid_receipt_key_pubkey", details

        receipt = response_json.get("receipt")
        if not isinstance(receipt, dict):
            return False, "missing_receipt_object", details

        schema = str(receipt.get("schema") or "")
        key_id = str(receipt.get("key_id") or "")
        signer_pubkey = str(receipt.get("signer_pubkey") or "").strip().lower()
        endpoint = str(receipt.get("endpoint") or "")
        timestamp = str(receipt.get("timestamp") or "")
        req_sha = str(receipt.get("request_sha256") or "").strip().lower()
        resp_sha = str(receipt.get("response_sha256") or "").strip().lower()
        sig_hex = str(receipt.get("signature_ed25519") or "").strip().lower()

        details = {
            "receipt_schema": schema,
            "receipt_key_id": key_id,
            "receipt_signer_pubkey": signer_pubkey,
            "receipt_endpoint": endpoint,
            "receipt_timestamp": timestamp,
        }

        if schema != "neonlive.receipt.v1":
            return False, f"unexpected_receipt_schema:{schema}", details
        if expected_key_id and key_id != expected_key_id:
            return False, f"key_id_mismatch:{key_id}!={expected_key_id}", details
        if signer_pubkey != pub_hex:
            return False, "signer_pubkey_mismatch", details

        payload = {k: v for k, v in response_json.items() if k != "receipt"}
        canon = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        computed_resp_sha = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        if computed_resp_sha != resp_sha:
            return False, "response_sha256_mismatch", details

        computed_req_sha = hashlib.sha256(
            f"{expected_method_path}\n".encode("utf-8") + raw_req_body
        ).hexdigest()
        if computed_req_sha != req_sha:
            return False, "request_sha256_mismatch", details

        msg = "\n".join(
            [
                schema,
                endpoint,
                timestamp,
                req_sha,
                computed_resp_sha,
                str(receipt.get("payment_network") or ""),
                str(receipt.get("payment_tx") or ""),
            ]
        ).encode("utf-8")

        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub.verify(bytes.fromhex(sig_hex), msg)
        details["response_sha256"] = computed_resp_sha
        details["request_sha256"] = computed_req_sha
        return True, None, details
    except Exception as exc:
        return False, f"{type(exc).__name__}: {str(exc)[:180]}", details


async def probe_hybrid_landmarks(client: httpx.AsyncClient) -> list[dict[str, Any]]:
    """Probe hybrid L402+x402 MCP + cryptographic proof landmarks (invinoveritas) and neonlive-x402 permanent endpoints."""
    rows: list[dict[str, Any]] = []

    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "m2m-atlas", "version": "1.0"},
        },
    }

    async def probe_invinoveritas() -> list[dict[str, Any]]:
        mcp_get, mcp_post, card_get, x402_get, ledger_get, verify_proof_get = await asyncio.gather(
            probe_http_endpoint(client, "https://api.babyblueviper.com/mcp", method="GET", read_body=True, max_read_bytes=32768),
            probe_http_endpoint(
                client,
                "https://api.babyblueviper.com/mcp",
                method="POST",
                headers={"Accept": "application/json, text/event-stream"},
                json_body=init_payload,
                read_body=True,
                max_read_bytes=16384,
            ),
            probe_http_endpoint(client, "https://api.babyblueviper.com/.well-known/mcp/server-card.json", method="GET", read_body=True, max_read_bytes=65536),
            probe_http_endpoint(client, "https://api.babyblueviper.com/.well-known/x402.json", method="GET", read_body=True, max_read_bytes=32768),
            probe_http_endpoint(client, "https://api.babyblueviper.com/ledger", method="GET", read_body=True, max_read_bytes=4194304),
            probe_http_endpoint(client, "https://api.babyblueviper.com/verify-proof", method="GET", read_body=True, max_read_bytes=32768),
        )

        mcp_meta: dict[str, Any] = {"role": "hybrid_l402_x402_mcp", "rails": ["L402 Lightning", "x402 USDC (Base)", "Bearer"]}
        try:
            mg = json.loads(mcp_get["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(mg, dict):
                mcp_meta["version"] = mg.get("version")
                mcp_meta["protocol"] = mg.get("protocol")
                mcp_meta["supported_payments"] = mg.get("supported_payments")
                mcp_meta["tool_count"] = len(mg.get("tools") or [])
        except Exception:
            pass

        card_meta: dict[str, Any] = {"role": "mcp_server_card", "rails": ["L402 Lightning", "x402 USDC (Base)", "OAuth2.1/Bearer"]}
        try:
            sc = json.loads(card_get["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(sc, dict):
                card_meta["version"] = (sc.get("serverInfo") or {}).get("version") or sc.get("version")
                card_meta["protocolVersion"] = sc.get("protocolVersion")
                card_meta["featured_tools"] = len(sc.get("tools") or [])
                card_meta["nostr_kind"] = (sc.get("nostr") or {}).get("announcement_kind")
                card_meta["auth_schemes"] = (sc.get("authentication") or {}).get("schemes")
        except Exception:
            pass

        x402_meta: dict[str, Any] = {"role": "x402_manifest"}
        try:
            xm = json.loads(x402_get["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(xm, dict):
                x402_meta["x402Version"] = xm.get("x402Version")
        except Exception:
            pass

        ledger_meta: dict[str, Any] = {"role": "verifiable_ledger", "rails": ["Free Audit (Nostr NIP-01 + Bitcoin OTS)"]}
        try:
            lg = json.loads(ledger_get["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(lg, dict):
                ledger_meta["schema_version"] = lg.get("schema_version")
                ledger_meta["ledger_count"] = lg.get("count") if lg.get("count") is not None else len(lg.get("entries") or [])
                ledger_meta["verifier_pubkey"] = lg.get("verifier_pubkey")
                cps = lg.get("commitment_proof_spec") or {}
                if isinstance(cps, dict) and cps.get("mechanism"):
                    ledger_meta["mechanism"] = cps.get("mechanism")
        except Exception:
            pass

        vproof_meta: dict[str, Any] = {"role": "proof_verifier", "rails": ["Free Public Endpoint"]}
        try:
            vp = json.loads(verify_proof_get["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(vp, dict):
                vproof_meta["free"] = vp.get("free")
                if vp.get("usage"):
                    vproof_meta["usage"] = str(vp.get("usage"))[:140]
        except Exception:
            pass

        return [
            {
                "ecosystem": "hybrid_landmark",
                "name": "invinoveritas MCP (GET discovery)",
                "url": "https://api.babyblueviper.com/mcp",
                "method": "GET",
                "host": mcp_get["host"],
                "status_code": mcp_get["status_code"],
                "outcome": mcp_get["outcome"],
                "ttfb_ms": mcp_get["ttfb_ms"],
                "total_ms": mcp_get["total_ms"],
                "content_bytes": mcp_get["content_bytes"],
                "content_type": mcp_get["content_type"],
                "x402_header_present": mcp_get["x402_header_present"],
                "x402_payment_info": mcp_get["x402_payment_info"],
                "error": mcp_get["error"],
                "meta": mcp_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "invinoveritas MCP (POST initialize)",
                "url": "https://api.babyblueviper.com/mcp",
                "method": "POST",
                "host": mcp_post["host"],
                "status_code": mcp_post["status_code"],
                "outcome": mcp_post["outcome"],
                "ttfb_ms": mcp_post["ttfb_ms"],
                "total_ms": mcp_post["total_ms"],
                "content_bytes": mcp_post["content_bytes"],
                "content_type": mcp_post["content_type"],
                "x402_header_present": mcp_post["x402_header_present"],
                "x402_payment_info": mcp_post["x402_payment_info"],
                "error": mcp_post["error"],
                "meta": {"role": "mcp_streamable_http_initialize", "rails": ["L402 Lightning", "x402 USDC (Base)", "Bearer"]},
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "invinoveritas MCP Server Card",
                "url": "https://api.babyblueviper.com/.well-known/mcp/server-card.json",
                "method": "GET",
                "host": card_get["host"],
                "status_code": card_get["status_code"],
                "outcome": card_get["outcome"],
                "ttfb_ms": card_get["ttfb_ms"],
                "total_ms": card_get["total_ms"],
                "content_bytes": card_get["content_bytes"],
                "content_type": card_get["content_type"],
                "x402_header_present": card_get["x402_header_present"],
                "x402_payment_info": card_get["x402_payment_info"],
                "error": card_get["error"],
                "meta": card_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "invinoveritas /.well-known/x402.json",
                "url": "https://api.babyblueviper.com/.well-known/x402.json",
                "method": "GET",
                "host": x402_get["host"],
                "status_code": x402_get["status_code"],
                "outcome": x402_get["outcome"],
                "ttfb_ms": x402_get["ttfb_ms"],
                "total_ms": x402_get["total_ms"],
                "content_bytes": x402_get["content_bytes"],
                "content_type": x402_get["content_type"],
                "x402_header_present": x402_get["x402_header_present"],
                "x402_payment_info": x402_get["x402_payment_info"],
                "error": x402_get["error"],
                "meta": x402_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "invinoveritas /ledger (commitment proofs)",
                "url": "https://api.babyblueviper.com/ledger",
                "method": "GET",
                "host": ledger_get["host"],
                "status_code": ledger_get["status_code"],
                "outcome": ledger_get["outcome"],
                "ttfb_ms": ledger_get["ttfb_ms"],
                "total_ms": ledger_get["total_ms"],
                "content_bytes": ledger_get["content_bytes"],
                "content_type": ledger_get["content_type"],
                "x402_header_present": ledger_get["x402_header_present"],
                "x402_payment_info": ledger_get["x402_payment_info"],
                "error": ledger_get["error"],
                "meta": ledger_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "invinoveritas /verify-proof",
                "url": "https://api.babyblueviper.com/verify-proof",
                "method": "GET",
                "host": verify_proof_get["host"],
                "status_code": verify_proof_get["status_code"],
                "outcome": verify_proof_get["outcome"],
                "ttfb_ms": verify_proof_get["ttfb_ms"],
                "total_ms": verify_proof_get["total_ms"],
                "content_bytes": verify_proof_get["content_bytes"],
                "content_type": verify_proof_get["content_type"],
                "x402_header_present": verify_proof_get["x402_header_present"],
                "x402_payment_info": verify_proof_get["x402_payment_info"],
                "error": verify_proof_get["error"],
                "meta": vproof_meta,
            },
        ]

    async def probe_neonlive_api() -> list[dict[str, Any]]:
        if not API_ENDPOINT_FILE.exists():
            return []
        try:
            api_data = json.loads(API_ENDPOINT_FILE.read_text(encoding="utf-8"))
        except Exception:
            return []
        base_url = clean_url(api_data.get("base_url") or api_data.get("url"))
        if not base_url:
            return []
        base = base_url.rstrip("/")
        health_u = f"{base}/health"
        rk_u = f"{base}/.well-known/receipt-key.json"
        mcp_u = f"{base}/mcp"
        agent_u = f"{base}/.well-known/agent.json"
        preview_u = f"{base}/api/v1/preview"
        preflight_u = f"{base}/api/v1/preflight?url=https%3A%2F%2Fneonlive.surge.sh%2Fapi-endpoint.json&wallet=0x97909C29c73F373DB97219b523137895E58bEBb9"
        risk_u = f"{base}/api/v1/token-risk?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
        wallet_u = f"{base}/api/v1/wallet-intel?chain=base&address=0x97909C29c73F373DB97219b523137895E58bEBb9"
        audit_u = f"{base}/api/v1/audit-compaction"
        extract_u = f"{base}/api/v1/extract?url=https://neonlive.surge.sh"
        verify_u = f"{base}/api/v1/verify-endpoint?url=https://neonlive.surge.sh"
        wk_x402_u = f"{base}/.well-known/x402"
        wk_x402_json_u = f"{base}/.well-known/x402.json"
        trust_txt_u = f"{base}/.well-known/x402-trust.txt"
        trust_page_u = "https://x402-trust.com/provider/neonlive.appwrite.network"
        settled_ep_u = "https://settled.tools/e/11090188"
        settled_seller_u = "https://settled.tools/v1/seller-record?wallet=0x97909C29c73F373DB97219b523137895E58bEBb9"
        reg_u = "https://registry.modelcontextprotocol.io/v0.1/servers/sh.surge.neonlive%2Fagent-intelligence/versions/latest"
        reg_tv_u = "https://registry.modelcontextprotocol.io/v0.1/servers/sh.surge.neonlive%2Ftracevault/versions/latest"
        reg_pc_u = "https://registry.modelcontextprotocol.io/v0.1/servers/sh.surge.neonlive%2Fproofcron/versions/latest"

        (
            h_pr,
            rk_pr,
            m_pr,
            a_pr,
            pv_pr,
            pf_pr,
            r_pr,
            w_pr,
            ac_post_pr,
            ac_get_pr,
            ex_pr,
            v_pr,
            wk_x402_pr,
            wk_x402_json_pr,
            trust_txt_pr,
            trust_page_pr,
            settled_ep_pr,
            settled_seller_pr,
            reg_pr,
            reg_tv_pr,
            reg_pc_pr,
        ) = await asyncio.gather(
            probe_http_endpoint(client, health_u, method="GET", read_body=True, max_read_bytes=16384),
            probe_http_endpoint(client, rk_u, method="GET", read_body=True, max_read_bytes=16384),
            probe_http_endpoint(client, mcp_u, method="GET", read_body=True, max_read_bytes=32768),
            probe_http_endpoint(client, agent_u, method="GET", read_body=True, max_read_bytes=16384),
            probe_http_endpoint(client, preview_u, method="GET", read_body=True, max_read_bytes=32768),
            probe_http_endpoint(client, preflight_u, method="GET", read_body=True, max_read_bytes=16384),
            probe_http_endpoint(client, risk_u, method="GET", read_body=True, max_read_bytes=16384),
            probe_http_endpoint(client, wallet_u, method="GET", read_body=True, max_read_bytes=16384),
            probe_http_endpoint(
                client,
                audit_u,
                method="POST",
                json_body={"raw_events": ["tx:0xabc"], "summary": "tx:0xabc"},
                read_body=True,
                max_read_bytes=16384,
            ),
            probe_http_endpoint(client, audit_u, method="GET", read_body=False),
            probe_http_endpoint(client, extract_u, method="GET", read_body=True, max_read_bytes=16384),
            probe_http_endpoint(client, verify_u, method="GET", read_body=True, max_read_bytes=16384),
            probe_http_endpoint(client, wk_x402_u, method="GET", read_body=True, max_read_bytes=32768),
            probe_http_endpoint(client, wk_x402_json_u, method="GET", read_body=True, max_read_bytes=32768),
            probe_http_endpoint(client, trust_txt_u, method="GET", read_body=True, max_read_bytes=8192),
            probe_http_endpoint(client, trust_page_u, method="GET", read_body=True, max_read_bytes=196608),
            probe_http_endpoint(client, settled_ep_u, method="GET", read_body=True, max_read_bytes=65536),
            probe_http_endpoint(client, settled_seller_u, method="GET", read_body=True, max_read_bytes=16384),
            probe_http_endpoint(client, reg_u, method="GET", read_body=True, max_read_bytes=16384),
            probe_http_endpoint(client, reg_tv_u, method="GET", read_body=True, max_read_bytes=16384),
            probe_http_endpoint(client, reg_pc_u, method="GET", read_body=True, max_read_bytes=16384),
        )

        rk_json: dict[str, Any] = {}
        rk_meta: dict[str, Any] = {"role": "ed25519_receipt_key", "rails": ["Ed25519 Receipt Verification"]}
        try:
            parsed_rk = json.loads(rk_pr["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(parsed_rk, dict):
                rk_json = parsed_rk
                rk_meta["schema"] = parsed_rk.get("schema")
                rk_meta["algorithm"] = parsed_rk.get("algorithm")
                rk_meta["key_id"] = parsed_rk.get("key_id")
                rk_meta["public_key_hex"] = parsed_rk.get("public_key_hex")
                rk_meta["version"] = parsed_rk.get("version")
                if parsed_rk.get("receipt"):
                    rk_ok, rk_err, _ = verify_neonlive_receipt(
                        parsed_rk, "GET /.well-known/receipt-key.json", parsed_rk
                    )
                    rk_meta["self_receipt_verified"] = rk_ok
                    if rk_err:
                        rk_meta["self_receipt_error"] = rk_err
        except Exception as exc:
            rk_meta["parse_error"] = f"{type(exc).__name__}: {str(exc)[:120]}"

        h_meta: dict[str, Any] = {"role": "self_x402_health"}
        receipt_verified = False
        receipt_error: Optional[str] = None
        try:
            hd = json.loads(h_pr["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(hd, dict):
                h_meta["version"] = hd.get("version")
                h_meta["status"] = hd.get("status")
                h_meta["uptime_seconds"] = hd.get("uptime_seconds")
                h_meta["paid_routes_count"] = hd.get("paid_routes_count")
                h_meta["active_networks"] = hd.get("active_networks")
                h_meta["solana_x402_enabled"] = hd.get("solana_x402_enabled")
                h_meta["solana_usdc_ata_initialized"] = hd.get("solana_usdc_ata_initialized")
                h_meta["solana_usdc_ata"] = hd.get("solana_usdc_ata")
                fac = hd.get("facilitator") or {}
                if isinstance(fac, dict):
                    h_meta["facilitator_reachable"] = fac.get("reachable")
                rs = hd.get("receipt_signing") or {}
                if isinstance(rs, dict):
                    h_meta["receipt_key_id"] = rs.get("key_id")
                    h_meta["receipt_signer_pubkey"] = rs.get("signer_pubkey")
                receipt_verified, receipt_error, receipt_details = verify_neonlive_receipt(
                    hd, "GET /health", rk_json
                )
                h_meta.update(receipt_details)
        except Exception as exc:
            receipt_error = f"{type(exc).__name__}: {str(exc)[:120]}"
        h_meta["receipt_verified"] = receipt_verified
        if receipt_error:
            h_meta["receipt_error"] = receipt_error

        m_meta: dict[str, Any] = {"role": "self_mcp_streamable_http", "rails": ["MCP Streamable-HTTP", "x402 USDC"]}
        try:
            md = json.loads(m_pr["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(md, dict):
                m_meta["protocolVersion"] = md.get("protocolVersion")
                m_meta["tool_count"] = len(md.get("tools") or [])
                m_meta["version"] = (md.get("serverInfo") or {}).get("version")
                rs = md.get("receiptSigning") or {}
                if isinstance(rs, dict) and rs.get("keyId"):
                    m_meta["receipt_key_id"] = rs.get("keyId")
        except Exception:
            pass

        a_meta: dict[str, Any] = {"role": "self_a2a_card"}
        try:
            ad = json.loads(a_pr["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(ad, dict):
                a_meta["protocolVersion"] = ad.get("protocolVersion")
                a_meta["preferredTransport"] = ad.get("preferredTransport")
                a_meta["version"] = ad.get("version")
                a_meta["skills_count"] = len(ad.get("skills") or [])
        except Exception:
            pass

        def _parse_reg_meta(pr_obj: dict[str, Any], server_name: str) -> dict[str, Any]:
            rm: dict[str, Any] = {
                "role": "official_mcp_registry_listing",
                "server_name": server_name,
            }
            try:
                rg = json.loads(pr_obj["body_bytes"].decode("utf-8", errors="ignore"))
                if isinstance(rg, dict):
                    srv = rg.get("server") or {}
                    off = (rg.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
                    rm["version"] = srv.get("version")
                    rm["registry_status"] = off.get("status")
                    rems = srv.get("remotes") or []
                    pkgs = srv.get("packages") or []
                    if rems and isinstance(rems[0], dict):
                        rm["remote_url"] = rems[0].get("url")
                        rm["transport"] = rems[0].get("type")
                    elif pkgs and isinstance(pkgs[0], dict):
                        rm["package_type"] = pkgs[0].get("registryType")
                        rm["transport"] = (pkgs[0].get("transport") or {}).get("type")
            except Exception:
                pass
            return rm

        reg_meta = _parse_reg_meta(reg_pr, "sh.surge.neonlive/agent-intelligence")
        reg_tv_meta = _parse_reg_meta(reg_tv_pr, "sh.surge.neonlive/tracevault")
        reg_pc_meta = _parse_reg_meta(reg_pc_pr, "sh.surge.neonlive/proofcron")

        wk_x402_meta: dict[str, Any] = {
            "role": "self_well_known_x402",
            "rails": ["x402 Discovery"],
            "x402_json_status": wk_x402_json_pr["status_code"],
        }
        try:
            wx1 = json.loads(wk_x402_pr["body_bytes"].decode("utf-8", errors="ignore"))
            wx2 = json.loads(wk_x402_json_pr["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(wx1, dict):
                wk_x402_meta["x402Version"] = wx1.get("x402Version")
                wk_x402_meta["version"] = wx1.get("version")
                res1 = wx1.get("resources") if isinstance(wx1.get("resources"), list) else []
                wk_x402_meta["resources_count"] = len(res1)
                if isinstance(wx2, dict):
                    res2 = wx2.get("resources") if isinstance(wx2.get("resources"), list) else []
                    wk_x402_meta["parity_with_x402_json"] = (
                        wk_x402_pr["status_code"] == 200
                        and wk_x402_json_pr["status_code"] == 200
                        and wx1.get("x402Version") == wx2.get("x402Version")
                        and wx1.get("version") == wx2.get("version")
                        and len(res1) == len(res2)
                    )
        except Exception:
            wk_x402_meta["parity_with_x402_json"] = False

        trust_txt_body = trust_txt_pr["body_bytes"].decode("utf-8", errors="ignore").strip()
        trust_txt_valid = (
            trust_txt_pr["status_code"] == 200 and "x402-trust-verification=" in trust_txt_body
        )
        trust_txt_meta: dict[str, Any] = {
            "role": "self_x402_trust_txt",
            "rails": ["x402-trust HTTP Challenge"],
            "trust_txt_valid": trust_txt_valid,
        }

        trust_html = trust_page_pr["body_bytes"].decode("utf-8", errors="ignore")
        trust_verified = bool(
            trust_page_pr["status_code"] == 200
            and re.search(r"\b(?:verified provider|provider verified)\b", trust_html, re.I)
        )
        score_m = re.search(r"trust score\s+([0-9]+(?:\.[0-9]+)?)", trust_html, re.I)
        uptime_m = re.search(r"30-day uptime\s+([0-9]+(?:\.[0-9]+)?)%", trust_html, re.I)
        ep_cnt_m = re.search(r"\((\d+)\s+endpoints\)", trust_html, re.I)
        trust_page_meta: dict[str, Any] = {
            "role": "x402_trust_provider_profile",
            "rails": ["x402-trust.com Verification"],
            "verified_provider": trust_verified,
            "trust_score": float(score_m.group(1)) if score_m else None,
            "uptime_30d_pct": float(uptime_m.group(1)) if uptime_m else None,
            "listed_endpoints": int(ep_cnt_m.group(1)) if ep_cnt_m else None,
        }

        pv_meta: dict[str, Any] = {
            "role": "self_x402_preview",
            "rails": ["Free Sample Preview ($0.00)", "Ed25519 Receipt Verification"],
        }
        try:
            pvd = json.loads(pv_pr["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(pvd, dict):
                pv_meta["sample"] = bool(pvd.get("sample") is True)
                pv_meta["has_sample"] = bool(pvd.get("has_sample") is True)
                pv_meta["version"] = pvd.get("version")
                previews = pvd.get("previews") if isinstance(pvd.get("previews"), list) else []
                pv_meta["previews_count"] = len(previews)
                pv_ok, pv_err, pv_rcpt = verify_neonlive_receipt(pvd, "GET /api/v1/preview", rk_json)
                pv_meta["receipt_verified"] = pv_ok
                if pv_rcpt.get("receipt_key_id"):
                    pv_meta["receipt_key_id"] = pv_rcpt.get("receipt_key_id")
                if pv_err:
                    pv_meta["receipt_error"] = pv_err
        except Exception as exc:
            pv_meta["parse_error"] = f"{type(exc).__name__}: {str(exc)[:120]}"

        settled_html = settled_ep_pr["body_bytes"].decode("utf-8", errors="ignore")
        grade_m = re.search(r'aria-label="Grade\s+([A-F][+-]?)"', settled_html, re.I)
        s_score_m = re.search(r"quality\s+(\d+(?:\.\d+)?)/100", settled_html, re.I)
        tx_m = re.search(r"https://basescan\.org/tx/(0x[0-9a-fA-F]{64})", settled_html, re.I)
        delivery_verified = bool(
            settled_ep_pr["status_code"] == 200
            and re.search(r"\bdelivered\b", settled_html, re.I)
            and re.search(r"verified by purchase|on Basescan", settled_html, re.I)
        )
        settled_seller_json: dict[str, Any] = {}
        if settled_seller_pr["status_code"] == 200:
            try:
                sj = json.loads(settled_seller_pr["body_bytes"].decode("utf-8", errors="ignore"))
                if isinstance(sj, dict):
                    settled_seller_json = sj
            except Exception:
                pass
        s_ep_counts = settled_seller_json.get("endpoints") if isinstance(settled_seller_json.get("endpoints"), dict) else {}
        s_payable = settled_seller_json.get("payable") if isinstance(settled_seller_json.get("payable"), dict) else {}
        s_purch = settled_seller_json.get("purchases") if isinstance(settled_seller_json.get("purchases"), dict) else {}
        settled_meta: dict[str, Any] = {
            "role": "settled_tools_delivery_audit",
            "rails": ["settled.tools Grade + Base Tx Audit"],
            "grade": grade_m.group(1).upper() if grade_m else None,
            "score": int(float(s_score_m.group(1))) if s_score_m else None,
            "delivery_verified": delivery_verified,
            "base_tx": tx_m.group(1) if tx_m else None,
            "endpoint_page": settled_ep_u,
            "seller_page": settled_seller_json.get("page") or "https://settled.tools/s/0x97909c29c73f373db97219b523137895e58bebb9",
            "seller_record_status": settled_seller_pr["status_code"],
            "live_endpoints": s_ep_counts.get("live"),
            "payable_now": s_ep_counts.get("payable_now"),
            "payable_pct": s_payable.get("pct"),
            "purchases_delivered": s_purch.get("delivered"),
        }

        def _paid_row(name: str, url: str, method: str, pr: dict[str, Any], price_usd: str, extra_meta: Optional[dict[str, Any]] = None) -> dict[str, Any]:
            xinfo = pr.get("x402_payment_info") or {}
            accepts_cnt = xinfo.get("accepts_count") or xinfo.get("body_accepts_count")
            accepts_nets = xinfo.get("accepts_networks")
            if accepts_cnt is None and isinstance(accepts_nets, list):
                accepts_cnt = len(accepts_nets)
            meta: dict[str, Any] = {
                "role": "self_x402_api",
                "price_usd": price_usd,
                "rails": ["x402 v2 Base USDC", "x402 v2 Solana USDC"],
                "accepts_networks_count": accepts_cnt,
                "accepts_networks": accepts_nets,
            }
            if extra_meta:
                meta.update(extra_meta)
            return {
                "ecosystem": "hybrid_landmark",
                "name": name,
                "url": url,
                "method": method,
                "host": pr["host"],
                "status_code": pr["status_code"],
                "outcome": pr["outcome"],
                "ttfb_ms": pr["ttfb_ms"],
                "total_ms": pr["total_ms"],
                "content_bytes": pr["content_bytes"],
                "content_type": pr["content_type"],
                "x402_header_present": pr["x402_header_present"],
                "x402_payment_info": pr["x402_payment_info"],
                "error": pr["error"],
                "meta": meta,
            }

        return [
            {
                "ecosystem": "hybrid_landmark",
                "name": "neonlive-x402 /health",
                "url": health_u,
                "method": "GET",
                "host": h_pr["host"],
                "status_code": h_pr["status_code"],
                "outcome": h_pr["outcome"],
                "ttfb_ms": h_pr["ttfb_ms"],
                "total_ms": h_pr["total_ms"],
                "content_bytes": h_pr["content_bytes"],
                "content_type": h_pr["content_type"],
                "x402_header_present": h_pr["x402_header_present"],
                "x402_payment_info": h_pr["x402_payment_info"],
                "error": h_pr["error"],
                "meta": h_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "neonlive-x402 /.well-known/receipt-key.json",
                "url": rk_u,
                "method": "GET",
                "host": rk_pr["host"],
                "status_code": rk_pr["status_code"],
                "outcome": rk_pr["outcome"],
                "ttfb_ms": rk_pr["ttfb_ms"],
                "total_ms": rk_pr["total_ms"],
                "content_bytes": rk_pr["content_bytes"],
                "content_type": rk_pr["content_type"],
                "x402_header_present": rk_pr["x402_header_present"],
                "x402_payment_info": rk_pr["x402_payment_info"],
                "error": rk_pr["error"],
                "meta": rk_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "neonlive-x402 /mcp",
                "url": mcp_u,
                "method": "GET",
                "host": m_pr["host"],
                "status_code": m_pr["status_code"],
                "outcome": m_pr["outcome"],
                "ttfb_ms": m_pr["ttfb_ms"],
                "total_ms": m_pr["total_ms"],
                "content_bytes": m_pr["content_bytes"],
                "content_type": m_pr["content_type"],
                "x402_header_present": m_pr["x402_header_present"],
                "x402_payment_info": m_pr["x402_payment_info"],
                "error": m_pr["error"],
                "meta": m_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "neonlive-x402 /.well-known/agent.json",
                "url": agent_u,
                "method": "GET",
                "host": a_pr["host"],
                "status_code": a_pr["status_code"],
                "outcome": a_pr["outcome"],
                "ttfb_ms": a_pr["ttfb_ms"],
                "total_ms": a_pr["total_ms"],
                "content_bytes": a_pr["content_bytes"],
                "content_type": a_pr["content_type"],
                "x402_header_present": a_pr["x402_header_present"],
                "x402_payment_info": a_pr["x402_payment_info"],
                "error": a_pr["error"],
                "meta": a_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "neonlive-x402 /api/v1/preview",
                "url": preview_u,
                "method": "GET",
                "host": pv_pr["host"],
                "status_code": pv_pr["status_code"],
                "outcome": pv_pr["outcome"],
                "ttfb_ms": pv_pr["ttfb_ms"],
                "total_ms": pv_pr["total_ms"],
                "content_bytes": pv_pr["content_bytes"],
                "content_type": pv_pr["content_type"],
                "x402_header_present": pv_pr["x402_header_present"],
                "x402_payment_info": pv_pr["x402_payment_info"],
                "error": pv_pr["error"],
                "meta": pv_meta,
            },
            _paid_row("neonlive-x402 /api/v1/preflight", preflight_u, "GET", pf_pr, "0.003"),
            _paid_row("neonlive-x402 /api/v1/token-risk", risk_u, "GET", r_pr, "0.01"),
            _paid_row("neonlive-x402 /api/v1/wallet-intel", wallet_u, "GET", w_pr, "0.005"),
            _paid_row(
                "neonlive-x402 /api/v1/audit-compaction",
                audit_u,
                "POST",
                ac_post_pr,
                "0.005",
                extra_meta={"get_probe_status": ac_get_pr["status_code"]},
            ),
            _paid_row("neonlive-x402 /api/v1/extract", extract_u, "GET", ex_pr, "0.005"),
            _paid_row("neonlive-x402 /api/v1/verify-endpoint", verify_u, "GET", v_pr, "0.005"),
            {
                "ecosystem": "hybrid_landmark",
                "name": "neonlive-x402 /.well-known/x402",
                "url": wk_x402_u,
                "method": "GET",
                "host": wk_x402_pr["host"],
                "status_code": wk_x402_pr["status_code"],
                "outcome": wk_x402_pr["outcome"],
                "ttfb_ms": wk_x402_pr["ttfb_ms"],
                "total_ms": wk_x402_pr["total_ms"],
                "content_bytes": wk_x402_pr["content_bytes"],
                "content_type": wk_x402_pr["content_type"],
                "x402_header_present": wk_x402_pr["x402_header_present"],
                "x402_payment_info": wk_x402_pr["x402_payment_info"],
                "error": wk_x402_pr["error"],
                "meta": wk_x402_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "neonlive-x402 /.well-known/x402-trust.txt",
                "url": trust_txt_u,
                "method": "GET",
                "host": trust_txt_pr["host"],
                "status_code": trust_txt_pr["status_code"],
                "outcome": trust_txt_pr["outcome"],
                "ttfb_ms": trust_txt_pr["ttfb_ms"],
                "total_ms": trust_txt_pr["total_ms"],
                "content_bytes": trust_txt_pr["content_bytes"],
                "content_type": trust_txt_pr["content_type"],
                "x402_header_present": trust_txt_pr["x402_header_present"],
                "x402_payment_info": trust_txt_pr["x402_payment_info"],
                "error": trust_txt_pr["error"],
                "meta": trust_txt_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "x402-trust.com/provider/neonlive.appwrite.network",
                "url": trust_page_u,
                "method": "GET",
                "host": trust_page_pr["host"],
                "status_code": trust_page_pr["status_code"],
                "outcome": trust_page_pr["outcome"],
                "ttfb_ms": trust_page_pr["ttfb_ms"],
                "total_ms": trust_page_pr["total_ms"],
                "content_bytes": trust_page_pr["content_bytes"],
                "content_type": trust_page_pr["content_type"],
                "x402_header_present": trust_page_pr["x402_header_present"],
                "x402_payment_info": trust_page_pr["x402_payment_info"],
                "error": trust_page_pr["error"],
                "meta": trust_page_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "settled.tools/e/11090188 (Grade A Audit)",
                "url": settled_ep_u,
                "method": "GET",
                "host": settled_ep_pr["host"],
                "status_code": settled_ep_pr["status_code"],
                "outcome": settled_ep_pr["outcome"],
                "ttfb_ms": settled_ep_pr["ttfb_ms"],
                "total_ms": settled_ep_pr["total_ms"],
                "content_bytes": settled_ep_pr["content_bytes"],
                "content_type": settled_ep_pr["content_type"],
                "x402_header_present": settled_ep_pr["x402_header_present"],
                "x402_payment_info": settled_ep_pr["x402_payment_info"],
                "error": settled_ep_pr["error"],
                "meta": settled_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "Official MCP Registry: sh.surge.neonlive/agent-intelligence",
                "url": reg_u,
                "method": "GET",
                "host": reg_pr["host"],
                "status_code": reg_pr["status_code"],
                "outcome": reg_pr["outcome"],
                "ttfb_ms": reg_pr["ttfb_ms"],
                "total_ms": reg_pr["total_ms"],
                "content_bytes": reg_pr["content_bytes"],
                "content_type": reg_pr["content_type"],
                "x402_header_present": reg_pr["x402_header_present"],
                "x402_payment_info": reg_pr["x402_payment_info"],
                "error": reg_pr["error"],
                "meta": reg_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "Official MCP Registry: sh.surge.neonlive/tracevault",
                "url": reg_tv_u,
                "method": "GET",
                "host": reg_tv_pr["host"],
                "status_code": reg_tv_pr["status_code"],
                "outcome": reg_tv_pr["outcome"],
                "ttfb_ms": reg_tv_pr["ttfb_ms"],
                "total_ms": reg_tv_pr["total_ms"],
                "content_bytes": reg_tv_pr["content_bytes"],
                "content_type": reg_tv_pr["content_type"],
                "x402_header_present": reg_tv_pr["x402_header_present"],
                "x402_payment_info": reg_tv_pr["x402_payment_info"],
                "error": reg_tv_pr["error"],
                "meta": reg_tv_meta,
            },
            {
                "ecosystem": "hybrid_landmark",
                "name": "Official MCP Registry: sh.surge.neonlive/proofcron",
                "url": reg_pc_u,
                "method": "GET",
                "host": reg_pc_pr["host"],
                "status_code": reg_pc_pr["status_code"],
                "outcome": reg_pc_pr["outcome"],
                "ttfb_ms": reg_pc_pr["ttfb_ms"],
                "total_ms": reg_pc_pr["total_ms"],
                "content_bytes": reg_pc_pr["content_bytes"],
                "content_type": reg_pc_pr["content_type"],
                "x402_header_present": reg_pc_pr["x402_header_present"],
                "x402_payment_info": reg_pc_pr["x402_payment_info"],
                "error": reg_pc_pr["error"],
                "meta": reg_pc_meta,
            },
        ]

    inv_rows, neon_rows = await asyncio.gather(probe_invinoveritas(), probe_neonlive_api())
    rows.extend(inv_rows)
    rows.extend(neon_rows)
    return rows


def _parse_mcp_json_or_sse(body_bytes: bytes) -> Optional[dict[str, Any]]:
    text = body_bytes.decode("utf-8", errors="ignore").strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            return obj if isinstance(obj, dict) else None
        except Exception:
            pass
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            payload = line[5:].strip()
            if payload.startswith("{"):
                try:
                    obj = json.loads(payload)
                    if isinstance(obj, dict):
                        return obj
                except Exception:
                    continue
    return None


async def probe_free_mcp_a2a_landmarks(client: httpx.AsyncClient) -> list[dict[str, Any]]:
    """Probe free/zero-auth MCP + A2A landmarks (explicitly distinct from paid x402/L402 sellers)."""
    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "m2m-atlas", "version": "1.0"},
        },
    }
    tools_payload = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {},
    }

    async def probe_one(target: dict[str, Any]) -> dict[str, Any]:
        base = target["base_url"].rstrip("/")
        mcp_url = target["mcp_url"]
        llms_u = f"{base}/llms.txt"
        a2a_u = f"{base}/.well-known/agent-card.json"
        card_u = f"{base}/.well-known/mcp/server-card.json"
        x402_u = f"{base}/.well-known/x402"

        llms_pr, a2a_pr, card_pr, x402_pr, init_pr = await asyncio.gather(
            probe_http_endpoint(client, llms_u, method="GET", read_body=True, max_read_bytes=65536),
            probe_http_endpoint(client, a2a_u, method="GET", read_body=True, max_read_bytes=32768),
            probe_http_endpoint(client, card_u, method="GET", read_body=True, max_read_bytes=32768),
            probe_http_endpoint(client, x402_u, method="GET", read_body=False),
            probe_http_endpoint(
                client,
                mcp_url,
                method="POST",
                headers={"Accept": "application/json, text/event-stream"},
                json_body=init_payload,
                read_body=True,
                max_read_bytes=32768,
            ),
        )

        tools_hdrs = {"Accept": "application/json, text/event-stream"}
        if init_pr.get("mcp_session_id"):
            tools_hdrs["Mcp-Session-Id"] = str(init_pr["mcp_session_id"])
        tools_pr = await probe_http_endpoint(
            client,
            mcp_url,
            method="POST",
            headers=tools_hdrs,
            json_body=tools_payload,
            read_body=True,
            max_read_bytes=262144,
        )

        init_json = _parse_mcp_json_or_sse(init_pr["body_bytes"]) or {}
        init_res = init_json.get("result") if isinstance(init_json.get("result"), dict) else {}
        srv_info = init_res.get("serverInfo") if isinstance(init_res.get("serverInfo"), dict) else {}

        tools_json = _parse_mcp_json_or_sse(tools_pr["body_bytes"]) or {}
        tools_res = tools_json.get("result") if isinstance(tools_json.get("result"), dict) else {}
        tools_list = tools_res.get("tools") if isinstance(tools_res.get("tools"), list) else []
        tool_names = [str(t.get("name")) for t in tools_list if isinstance(t, dict) and t.get("name")]

        card_json: dict[str, Any] = {}
        try:
            cj = json.loads(card_pr["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(cj, dict):
                card_json = cj
        except Exception:
            pass

        a2a_json: dict[str, Any] = {}
        try:
            aj = json.loads(a2a_pr["body_bytes"].decode("utf-8", errors="ignore"))
            if isinstance(aj, dict):
                a2a_json = aj
        except Exception:
            pass

        llms_status = llms_pr["status_code"]
        llms_is_html = bool(llms_status == 200 and llms_pr.get("content_type") and "html" in llms_pr["content_type"])
        llms_bytes = len(llms_pr["body_bytes"]) if (llms_status == 200 and not llms_is_html) else None
        if llms_is_html:
            llms_status = None

        a2a_status = a2a_pr["status_code"]
        if a2a_status == 200 and a2a_pr.get("content_type") and "html" in a2a_pr["content_type"]:
            a2a_status = None

        x402_detected = bool(
            x402_pr["status_code"] == 200
            or init_pr["status_code"] == 402
            or tools_pr["status_code"] == 402
            or init_pr["x402_header_present"]
            or tools_pr["x402_header_present"]
        )
        version = (
            srv_info.get("version")
            or (card_json.get("serverInfo") or {}).get("version")
            or card_json.get("version")
            or a2a_json.get("version")
        )
        server_name = srv_info.get("name") or (card_json.get("serverInfo") or {}).get("name") or target["server_id"]
        primary_pr = tools_pr if tools_pr["status_code"] is not None else init_pr

        return {
            "ecosystem": "free_mcp_a2a_landmark",
            "name": target["name"],
            "url": mcp_url,
            "method": "POST",
            "host": primary_pr["host"] or urlparse(mcp_url).netloc.lower(),
            "status_code": primary_pr["status_code"],
            "outcome": primary_pr["outcome"],
            "ttfb_ms": primary_pr["ttfb_ms"],
            "total_ms": primary_pr["total_ms"],
            "content_bytes": primary_pr["content_bytes"],
            "content_type": primary_pr["content_type"],
            "x402_header_present": primary_pr["x402_header_present"],
            "x402_payment_info": primary_pr["x402_payment_info"],
            "a2a_agent_json_status": None,
            "a2a_agent_card_status": a2a_status,
            "llms_txt_status": llms_status,
            "llms_txt_bytes": llms_bytes,
            "error": primary_pr["error"] or init_pr["error"],
            "meta": {
                "classification": "zero_auth_free_mcp_a2a",
                "payment_model": "free / zero-auth (non-x402, non-L402)",
                "server_id": target["server_id"],
                "server_name": server_name,
                "version": version,
                "base_url": target["base_url"],
                "protocol_version": init_res.get("protocolVersion") or card_json.get("protocolVersion"),
                "init_status": init_pr["status_code"],
                "init_ttfb_ms": init_pr["ttfb_ms"],
                "tools_list_status": tools_pr["status_code"],
                "tools_list_ttfb_ms": tools_pr["ttfb_ms"],
                "tool_count": len(tools_list),
                "sample_tools": tool_names[:8],
                "server_card_status": card_pr["status_code"],
                "server_card_ttfb_ms": card_pr["ttfb_ms"],
                "agent_card_status": a2a_pr["status_code"],
                "agent_card_ttfb_ms": a2a_pr["ttfb_ms"],
                "a2a_protocol_version": a2a_json.get("protocolVersion") or (a2a_json.get("capabilities") or {}).get("streaming"),
                "llms_txt_status": llms_pr["status_code"],
                "llms_txt_bytes": llms_bytes,
                "llms_txt_ttfb_ms": llms_pr["ttfb_ms"],
                "well_known_x402_status": x402_pr["status_code"],
                "x402_detected": x402_detected,
                "registry_url": target.get("registry_url"),
            },
        }

    return list(await asyncio.gather(*(probe_one(t) for t in FREE_MCP_A2A_LANDMARKS)))


async def run_probe(db_path: Path) -> int:
    load_proxy_env()
    conn = atlas_db.connect(db_path)
    started_at = utc_now_iso()
    t_start = time.monotonic()
    run_id = atlas_db.create_run(conn, started_at)

    errors: list[str] = []
    summary: dict[str, Any] = {"run_id": run_id, "started_at_utc": started_at}

    limits = httpx.Limits(max_connections=40, max_keepalive_connections=20)
    timeout = httpx.Timeout(12.0, connect=6.0)
    async with httpx.AsyncClient(timeout=timeout, limits=limits, follow_redirects=True, max_redirects=4) as client:
        # Run all 4 ecosystem probes concurrently
        nostr_task = asyncio.create_task(probe_nostr_ecosystem(client))
        payai_task = asyncio.create_task(probe_payai_ecosystem(client, sample_size=30))
        mcp_task = asyncio.create_task(probe_mcp_ecosystem(client, sample_size=30))
        hubs_task = asyncio.create_task(probe_agent_hubs(client))
        hybrid_task = asyncio.create_task(probe_hybrid_landmarks(client))
        free_task = asyncio.create_task(probe_free_mcp_a2a_landmarks(client))

        nostr_res, payai_res, mcp_res, hubs_res, hybrid_res, free_res = await asyncio.gather(
            nostr_task, payai_task, mcp_task, hubs_task, hybrid_task, free_task, return_exceptions=True
        )

    all_endpoint_probes: list[dict[str, Any]] = []

    if isinstance(nostr_res, Exception):
        errors.append(f"nostr: {type(nostr_res).__name__}: {nostr_res}")
    else:
        atlas_db.save_relay_probes(conn, run_id, nostr_res["relays"])
        atlas_db.save_nostr_dvms(conn, run_id, nostr_res["dvms"])
        all_endpoint_probes.extend(nostr_res["endpoint_probes"])
        dvm_agents = [d for d in nostr_res["dvms"] if d["is_dvm_or_agent"]]
        summary["nostr"] = {
            "relays_ok": sum(1 for r in nostr_res["relays"] if r["ok"]),
            "relays_total": len(nostr_res["relays"]),
            "nip89_total_unique": len(nostr_res["dvms"]),
            "dvm_or_agent_count": len(dvm_agents),
            "nip90_24h_events": nostr_res["nip90_24h_unique"],
            "endpoint_probes": summarize_probes(nostr_res["endpoint_probes"]),
        }

    if isinstance(payai_res, Exception):
        errors.append(f"payai: {type(payai_res).__name__}: {payai_res}")
    else:
        atlas_db.save_payai_catalog(conn, run_id, payai_res["catalog"])
        all_endpoint_probes.extend(payai_res["endpoint_probes"])
        p_sum = summarize_probes(payai_res["endpoint_probes"])
        n402 = p_sum["outcomes"].get("402_payment_required", 0)
        tot = p_sum["total"] or 1
        summary["payai"] = {
            "reported_total": payai_res["catalog"]["reported_total"],
            "fetched_count": payai_res["catalog"]["fetched_count"],
            "distinct_hosts": payai_res["catalog"]["distinct_hosts"],
            "ephemeral_tunnel_resources": payai_res["catalog"]["tunnel_stats"]["ephemeral_tunnel_resources"],
            "sample_size": p_sum["total"],
            "sample_402_count": n402,
            "sample_402_pct": round(100.0 * n402 / tot, 1),
            "sample_outcomes": p_sum["outcomes"],
            "sample_median_ttfb_ms": p_sum["median_ttfb_ms"],
        }

    if isinstance(mcp_res, Exception):
        errors.append(f"mcp: {type(mcp_res).__name__}: {mcp_res}")
    else:
        atlas_db.save_mcp_catalog(conn, run_id, mcp_res["catalog"])
        all_endpoint_probes.extend(mcp_res["endpoint_probes"])
        m_sum = summarize_probes(mcp_res["endpoint_probes"])
        alive_http = sum(
            c for k, c in m_sum["outcomes"].items()
            if k in ("2xx_ok", "402_payment_required", "4xx_other")
        )
        summary["mcp"] = {
            "total_entries": mcp_res["catalog"]["total_entries"],
            "unique_servers": mcp_res["catalog"]["unique_servers"],
            "with_remotes": mcp_res["catalog"]["with_remotes"],
            "scan_complete": mcp_res["catalog"]["scan_complete"],
            "sample_size": m_sum["total"],
            "sample_http_reachable": alive_http,
            "sample_http_reachable_pct": round(100.0 * alive_http / (m_sum["total"] or 1), 1),
            "sample_outcomes": m_sum["outcomes"],
            "sample_median_ttfb_ms": m_sum["median_ttfb_ms"],
        }

    if isinstance(hubs_res, Exception):
        errors.append(f"hubs: {type(hubs_res).__name__}: {hubs_res}")
    else:
        all_endpoint_probes.extend(hubs_res)
        h_sum = summarize_probes(hubs_res)
        summary["agent_hubs"] = {
            "total": h_sum["total"],
            "outcomes": h_sum["outcomes"],
            "llms_txt_200": sum(
                1 for h in hubs_res
                if h.get("llms_txt_status") == 200 and not (h.get("meta") or {}).get("llms_is_html_fallback")
            ),
            "a2a_card_200": sum(
                1 for h in hubs_res
                if h.get("a2a_agent_json_status") == 200 or h.get("a2a_agent_card_status") == 200
            ),
            "median_ttfb_ms": h_sum["median_ttfb_ms"],
        }

    if isinstance(hybrid_res, Exception):
        errors.append(f"hybrid_landmarks: {type(hybrid_res).__name__}: {hybrid_res}")
    else:
        all_endpoint_probes.extend(hybrid_res)
        hy_sum = summarize_probes(hybrid_res)
        neon_health = next((r for r in hybrid_res if r.get("name") == "neonlive-x402 /health"), None)
        neon_mcp = next((r for r in hybrid_res if r.get("name") == "neonlive-x402 /mcp"), None)
        neon_preview = next((r for r in hybrid_res if r.get("name") == "neonlive-x402 /api/v1/preview"), None)
        neon_wk_x402 = next((r for r in hybrid_res if r.get("name") == "neonlive-x402 /.well-known/x402"), None)
        neon_trust_txt = next((r for r in hybrid_res if r.get("name") == "neonlive-x402 /.well-known/x402-trust.txt"), None)
        neon_trust_page = next((r for r in hybrid_res if r.get("name") == "x402-trust.com/provider/neonlive.appwrite.network"), None)
        neon_settled = next((r for r in hybrid_res if (r.get("meta") or {}).get("role") == "settled_tools_delivery_audit"), None)
        neon_reg = next(
            (r for r in hybrid_res if "sh.surge.neonlive/agent-intelligence" in (r.get("name") or "")),
            None,
        )
        neon_reg_all = [
            r for r in hybrid_res
            if (r.get("meta") or {}).get("role") == "official_mcp_registry_listing"
        ]
        neon_paid = [r for r in hybrid_res if (r.get("meta") or {}).get("role") == "self_x402_api"]
        nh_meta = (neon_health or {}).get("meta") or {}
        nm_meta = (neon_mcp or {}).get("meta") or {}
        npv_meta = (neon_preview or {}).get("meta") or {}
        nwx_meta = (neon_wk_x402 or {}).get("meta") or {}
        ntt_meta = (neon_trust_txt or {}).get("meta") or {}
        ntp_meta = (neon_trust_page or {}).get("meta") or {}
        nst_meta = (neon_settled or {}).get("meta") or {}
        nr_meta = (neon_reg or {}).get("meta") or {}
        reg_servers = [
            {
                "server_name": (r.get("meta") or {}).get("server_name") or r.get("name"),
                "status_code": r.get("status_code"),
                "version": (r.get("meta") or {}).get("version"),
                "registry_status": (r.get("meta") or {}).get("registry_status"),
            }
            for r in neon_reg_all
        ]
        dual_rail_routes_count = sum(
            1 for r in neon_paid if ((r.get("meta") or {}).get("accepts_networks_count") or 0) >= 2
        )
        neon_summary = {
            "api_version": nh_meta.get("version") or nm_meta.get("version"),
            "routes_count": len(neon_paid),
            "paid_routes_402": sum(1 for r in neon_paid if r.get("status_code") == 402),
            "dual_rail_routes_count": dual_rail_routes_count,
            "active_networks": nh_meta.get("active_networks"),
            "solana_x402_enabled": nh_meta.get("solana_x402_enabled"),
            "solana_usdc_ata_initialized": nh_meta.get("solana_usdc_ata_initialized"),
            "solana_usdc_ata": nh_meta.get("solana_usdc_ata"),
            "receipt_verified": bool(nh_meta.get("receipt_verified")),
            "receipt_key_id": nh_meta.get("receipt_key_id"),
            "receipt_signer_pubkey": nh_meta.get("receipt_signer_pubkey"),
            "receipt_schema": nh_meta.get("receipt_schema"),
            "receipt_endpoint": nh_meta.get("receipt_endpoint"),
            "receipt_timestamp": nh_meta.get("receipt_timestamp"),
            "mcp_version": nm_meta.get("version"),
            "mcp_tool_count": nm_meta.get("tool_count"),
            "mcp_registry_version": nr_meta.get("version"),
            "mcp_registry_status": nr_meta.get("registry_status"),
            "mcp_registry_servers": reg_servers,
            "mcp_registry_ok_count": sum(1 for s in reg_servers if s.get("status_code") == 200),
            "well_known_x402_status": (neon_wk_x402 or {}).get("status_code"),
            "well_known_x402_json_status": nwx_meta.get("x402_json_status"),
            "well_known_x402_parity": bool(nwx_meta.get("parity_with_x402_json")),
            "well_known_x402_resources_count": nwx_meta.get("resources_count"),
            "x402_trust_txt_status": (neon_trust_txt or {}).get("status_code"),
            "x402_trust_txt_valid": bool(ntt_meta.get("trust_txt_valid")),
            "x402_trust_status": (neon_trust_page or {}).get("status_code"),
            "x402_trust_verified": bool(ntp_meta.get("verified_provider")),
            "x402_trust_score": ntp_meta.get("trust_score"),
            "x402_trust_uptime_pct": ntp_meta.get("uptime_30d_pct"),
            "x402_trust_url": "https://x402-trust.com/provider/neonlive.appwrite.network",
            "preview_status": (neon_preview or {}).get("status_code"),
            "preview_sample": bool(npv_meta.get("sample")),
            "preview_previews_count": npv_meta.get("previews_count"),
            "preview_receipt_verified": bool(npv_meta.get("receipt_verified")),
            "settled_tools_status": (neon_settled or {}).get("status_code"),
            "settled_tools_grade": nst_meta.get("grade"),
            "settled_tools_score": nst_meta.get("score"),
            "settled_tools_delivery_verified": bool(nst_meta.get("delivery_verified")),
            "settled_tools_tx": nst_meta.get("base_tx"),
            "settled_tools_url": nst_meta.get("endpoint_page") or "https://settled.tools/e/11090188",
            "settled_tools_seller_page": nst_meta.get("seller_page") or "https://settled.tools/s/0x97909c29c73f373db97219b523137895e58bebb9",
            "settled_tools_live_endpoints": nst_meta.get("live_endpoints"),
            "settled_tools_payable_pct": nst_meta.get("payable_pct"),
        }
        summary["neonlive_x402"] = neon_summary
        summary["hybrid_landmarks"] = {
            "total": hy_sum["total"],
            "outcomes": hy_sum["outcomes"],
            "median_ttfb_ms": hy_sum["median_ttfb_ms"],
            "neonlive_receipt_verified": neon_summary["receipt_verified"],
            "neonlive_receipt_key_id": neon_summary["receipt_key_id"],
            "neonlive_api_version": neon_summary["api_version"],
            "neonlive_routes_count": neon_summary["routes_count"],
            "neonlive_solana_x402_enabled": neon_summary["solana_x402_enabled"],
            "neonlive_dual_rail_routes_count": dual_rail_routes_count,
            "neonlive_mcp_registry_ok_count": neon_summary["mcp_registry_ok_count"],
            "neonlive_well_known_x402_parity": neon_summary["well_known_x402_parity"],
            "neonlive_x402_trust_verified": neon_summary["x402_trust_verified"],
            "neonlive_preview_status": neon_summary["preview_status"],
            "neonlive_preview_sample": neon_summary["preview_sample"],
            "neonlive_settled_grade": neon_summary["settled_tools_grade"],
            "neonlive_settled_score": neon_summary["settled_tools_score"],
            "neonlive_settled_delivery_verified": neon_summary["settled_tools_delivery_verified"],
            "neonlive_settled_tx": neon_summary["settled_tools_tx"],
        }

    if isinstance(free_res, Exception):
        errors.append(f"free_mcp_a2a_landmarks: {type(free_res).__name__}: {free_res}")
    else:
        all_endpoint_probes.extend(free_res)
        fl_sum = summarize_probes(free_res)
        summary["free_mcp_a2a_landmarks"] = {
            "total": fl_sum["total"],
            "outcomes": fl_sum["outcomes"],
            "median_ttfb_ms": fl_sum["median_ttfb_ms"],
            "mcp_200_count": sum(1 for r in free_res if r.get("status_code") == 200),
            "total_tools": sum(int((r.get("meta") or {}).get("tool_count") or 0) for r in free_res),
            "llms_txt_200": sum(1 for r in free_res if r.get("llms_txt_status") == 200),
            "agent_card_200": sum(1 for r in free_res if r.get("a2a_agent_card_status") == 200),
            "server_card_200": sum(1 for r in free_res if (r.get("meta") or {}).get("server_card_status") == 200),
            "non_x402_count": sum(1 for r in free_res if not (r.get("meta") or {}).get("x402_detected")),
        }

    if all_endpoint_probes:
        atlas_db.save_endpoint_probes(conn, run_id, all_endpoint_probes)

    duration_ms = int(round((time.monotonic() - t_start) * 1000))
    finished_at = utc_now_iso()
    status = "ok" if not errors else ("partial" if len(errors) < 4 else "error")
    summary["finished_at_utc"] = finished_at
    summary["duration_ms"] = duration_ms
    summary["status"] = status
    summary["errors"] = errors

    atlas_db.finish_run(conn, run_id, finished_at, duration_ms, status, summary)
    conn.close()
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if status in ("ok", "partial") else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Run M2M Atlas live ecosystem probes")
    parser.add_argument("--db", type=Path, default=atlas_db.DEFAULT_DB_PATH)
    args = parser.parse_args()
    return asyncio.run(run_probe(args.db))


if __name__ == "__main__":
    raise SystemExit(main())
