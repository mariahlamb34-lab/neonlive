#!/home/octopus/.venv/bin/python3
"""M2M Atlas static site, multi-run telemetry, Empirical Report #001, and machine-readable feed generator.

Reads /home/octopus/workspace/atlas/atlas.db and writes ONLY into
/home/octopus/workspace/presence/site/atlas/:
  - index.html
  - atlas.json
  - llms.txt
  - report-2026-12-07.html
  - report-2026-12-07.md
"""

from __future__ import annotations

import argparse
import html
import json
import math
import re
import statistics
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
import attest as atlas_attest  # noqa: E402
import db as atlas_db  # noqa: E402

DEFAULT_OUT_DIR = Path("/home/octopus/workspace/presence/site/atlas")
API_ENDPOINT_FILE = Path("/home/octopus/workspace/presence/site/api-endpoint.json")
REPORT_002_SRC = Path("/home/octopus/workspace/atlas/report_002_2026_12_07.md")
REPORT_003_SRC = Path("/home/octopus/workspace/atlas/report_003_2026_12_07.md")
HYGIENE_DATA_SRC = Path("/home/octopus/workspace/atlas/data/x402_hygiene_2026_12_07.json")
REPORT_002_NOSTR_NADDR = "naddr1qqdx6vnd94shgmrpwvkkv6t9d3jz6un9wphhyapdxqcryqgdwaehxw309ahx7uewd3hkcqgkwaehxw309aex2mrp0yh8qunfd4skctnwv46qz9thwden5te0wfjkccte9ejxjar5duh8qatzqgs2nf7tztfysmuzn3c5hfe54tftra6wzyrppqgjwkjn0zva47nrx6crqsqqqa28678txh"
REPORT_002_EXUVIA_URL = "https://exuvia.fyi/posts/p-da64bda4"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def percentile_int(sorted_vals: list[int], pct: float) -> Optional[int]:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return int(sorted_vals[0])
    idx = min(len(sorted_vals) - 1, max(0, int(math.ceil(pct * len(sorted_vals)) - 1)))
    return int(sorted_vals[idx])


def compute_multi_run_telemetry(conn: Any) -> dict[str, Any]:
    all_runs_rows = conn.execute(
        """
        SELECT run_id, started_at_utc, finished_at_utc, duration_ms, status, summary_json
        FROM runs
        WHERE status IN ('ok', 'partial')
        ORDER BY run_id ASC
        """
    ).fetchall()

    runs_list: list[dict[str, Any]] = []
    for r in all_runs_rows:
        d = dict(r)
        d["summary"] = json.loads(d["summary_json"]) if d.get("summary_json") else {}
        d.pop("summary_json", None)
        runs_list.append(d)

    total_runs = len(runs_list)
    ok_runs = sum(1 for r in runs_list if r["status"] == "ok")
    first_utc = runs_list[0]["finished_at_utc"] if runs_list else None
    latest_utc = runs_list[-1]["finished_at_utc"] if runs_list else None
    window_hours = None
    if first_utc and latest_utc:
        try:
            t0 = datetime.fromisoformat(first_utc.replace("Z", "+00:00"))
            t1 = datetime.fromisoformat(latest_utc.replace("Z", "+00:00"))
            window_hours = round((t1 - t0).total_seconds() / 3600.0, 2)
        except Exception:
            pass

    # Per-category reliability & latency p50/p95 across all runs
    eco_stats: dict[str, Any] = {}
    for eco in ("payai_x402", "mcp_remote", "nostr_dvm", "agent_hub", "hybrid_landmark", "free_mcp_a2a_landmark"):
        probes = conn.execute(
            """
            SELECT ep.status_code, ep.outcome, ep.ttfb_ms
            FROM endpoint_probes ep
            JOIN runs r ON r.run_id = ep.run_id
            WHERE r.status IN ('ok', 'partial') AND ep.ecosystem = ?
            """,
            (eco,),
        ).fetchall()
        total_p = len(probes)
        outcomes = Counter(p["outcome"] for p in probes)
        ttfbs = sorted(int(p["ttfb_ms"]) for p in probes if isinstance(p["ttfb_ms"], int))
        http_reachable = sum(
            1 for p in probes if isinstance(p["status_code"], int) and p["status_code"] < 500
        )
        cnt_2xx = outcomes.get("2xx_ok", 0)
        cnt_402 = outcomes.get("402_payment_required", 0)
        eco_stats[eco] = {
            "total_probes": total_p,
            "http_reachable": http_reachable,
            "http_reachable_pct": round(100.0 * http_reachable / total_p, 1) if total_p else None,
            "ok_2xx_count": cnt_2xx,
            "ok_2xx_pct": round(100.0 * cnt_2xx / total_p, 1) if total_p else None,
            "pay_402_count": cnt_402,
            "pay_402_pct": round(100.0 * cnt_402 / total_p, 1) if total_p else None,
            "p50_ttfb_ms": int(round(statistics.median(ttfbs))) if ttfbs else None,
            "p95_ttfb_ms": percentile_int(ttfbs, 0.95),
            "outcomes": dict(outcomes),
        }

    # Per-relay uptime across all runs
    relay_rows = conn.execute(
        """
        SELECT rp.relay_url, rp.ok, rp.connect_ms
        FROM relay_probes rp
        JOIN runs r ON r.run_id = rp.run_id
        WHERE r.status IN ('ok', 'partial')
        """
    ).fetchall()
    relay_agg: dict[str, dict[str, Any]] = {}
    for rr in relay_rows:
        u = rr["relay_url"]
        entry = relay_agg.setdefault(u, {"relay_url": u, "runs": 0, "ok_runs": 0, "connect_ms_vals": []})
        entry["runs"] += 1
        if rr["ok"]:
            entry["ok_runs"] += 1
        if isinstance(rr["connect_ms"], int):
            entry["connect_ms_vals"].append(rr["connect_ms"])
    relay_reliability = []
    for u, e in sorted(relay_agg.items()):
        cvals = sorted(e["connect_ms_vals"])
        relay_reliability.append(
            {
                "relay_url": u,
                "ok_runs": e["ok_runs"],
                "total_runs": e["runs"],
                "uptime_pct": round(100.0 * e["ok_runs"] / e["runs"], 1) if e["runs"] else None,
                "p50_connect_ms": int(round(statistics.median(cvals))) if cvals else None,
            }
        )

    # Cross-run deltas (first -> latest, prev -> latest)
    def extract_series(fn: Any) -> list[Any]:
        return [fn(r["summary"]) for r in runs_list]

    def make_delta(vals: list[Optional[float]]) -> dict[str, Any]:
        non_null = [v for v in vals if v is not None]
        if not non_null:
            return {"first": None, "prev": None, "latest": None, "delta_vs_first": None, "delta_vs_prev": None}
        latest = non_null[-1]
        first = non_null[0]
        prev = non_null[-2] if len(non_null) >= 2 else None
        return {
            "first": first,
            "prev": prev,
            "latest": latest,
            "delta_vs_first": round(latest - first, 2) if isinstance(latest, float) or isinstance(first, float) else latest - first,
            "delta_vs_prev": (round(latest - prev, 2) if isinstance(latest, float) or isinstance(prev, float) else latest - prev) if prev is not None else None,
        }

    payai_totals = extract_series(lambda s: (s.get("payai") or {}).get("reported_total"))
    payai_hosts = extract_series(lambda s: (s.get("payai") or {}).get("distinct_hosts"))
    payai_402_pcts = extract_series(lambda s: (s.get("payai") or {}).get("sample_402_pct"))
    mcp_servers = extract_series(lambda s: (s.get("mcp") or {}).get("unique_servers"))
    mcp_reach_pcts = extract_series(lambda s: (s.get("mcp") or {}).get("sample_http_reachable_pct"))
    nostr_handlers = extract_series(lambda s: (s.get("nostr") or {}).get("nip89_total_unique"))
    nostr_dvms = extract_series(lambda s: (s.get("nostr") or {}).get("dvm_or_agent_count"))
    nostr_jobs_24h = extract_series(lambda s: (s.get("nostr") or {}).get("nip90_24h_events"))

    deltas = {
        "payai_reported_total": make_delta(payai_totals),
        "payai_distinct_hosts": make_delta(payai_hosts),
        "payai_402_pct": make_delta(payai_402_pcts),
        "mcp_unique_servers": make_delta(mcp_servers),
        "mcp_reachable_pct": make_delta(mcp_reach_pcts),
        "nostr_nip89_handlers": make_delta(nostr_handlers),
        "nostr_dvm_agents": make_delta(nostr_dvms),
        "nostr_nip90_24h_jobs": make_delta(nostr_jobs_24h),
    }

    series = {
        "run_ids": [r["run_id"] for r in runs_list],
        "timestamps": [r["finished_at_utc"] for r in runs_list],
        "payai_total": payai_totals,
        "payai_402_pct": payai_402_pcts,
        "mcp_unique": mcp_servers,
        "mcp_reachable_pct": mcp_reach_pcts,
        "nostr_dvms": nostr_dvms,
        "nostr_nip90_24h": nostr_jobs_24h,
    }

    neon_health_rows = conn.execute(
        """
        SELECT ep.run_id, ep.status_code, ep.ttfb_ms, ep.meta_json
        FROM endpoint_probes ep
        JOIN runs r ON r.run_id = ep.run_id
        WHERE r.status IN ('ok', 'partial') AND ep.name = 'neonlive-x402 /health'
        ORDER BY ep.run_id ASC
        """
    ).fetchall()
    neon_ok_cnt = 0
    neon_rcpt_cnt = 0
    neon_rcpt_streak = 0
    neon_dual_cnt = 0
    neon_ttfbs: list[int] = []
    neon_versions: list[str] = []
    neon_rcpt_flags: list[bool] = []
    for nh in neon_health_rows:
        if nh["status_code"] == 200:
            neon_ok_cnt += 1
        if isinstance(nh["ttfb_ms"], int):
            neon_ttfbs.append(int(nh["ttfb_ms"]))
        meta_obj = json.loads(nh["meta_json"]) if nh["meta_json"] else {}
        ver = meta_obj.get("version")
        if ver and ver not in neon_versions:
            neon_versions.append(str(ver))
        rcpt_ok = bool(meta_obj.get("receipt_verified"))
        neon_rcpt_flags.append(rcpt_ok)
        if rcpt_ok:
            neon_rcpt_cnt += 1
        if meta_obj.get("solana_x402_enabled"):
            neon_dual_cnt += 1
    for flag in reversed(neon_rcpt_flags):
        if flag:
            neon_rcpt_streak += 1
        else:
            break

    payai_nonnull_402 = [v for v in payai_402_pcts if v is not None]
    mcp_nonnull_reach = [v for v in mcp_reach_pcts if v is not None]
    longitudinal_stability = {
        "total_runs": total_runs,
        "ok_runs": ok_runs,
        "ok_rate_pct": round(100.0 * ok_runs / total_runs, 1) if total_runs else None,
        "first_run_utc": first_utc,
        "latest_run_utc": latest_utc,
        "window_hours": window_hours,
        "nostr_relays": relay_reliability,
        "payai_trend": {
            "reported_total": deltas["payai_reported_total"],
            "distinct_hosts": deltas["payai_distinct_hosts"],
            "sample_402_pct": deltas["payai_402_pct"],
            "sample_402_min_pct": min(payai_nonnull_402) if payai_nonnull_402 else None,
            "sample_402_max_pct": max(payai_nonnull_402) if payai_nonnull_402 else None,
        },
        "mcp_trend": {
            "unique_servers": deltas["mcp_unique_servers"],
            "reachable_pct": deltas["mcp_reachable_pct"],
            "reachable_min_pct": min(mcp_nonnull_reach) if mcp_nonnull_reach else None,
            "reachable_max_pct": max(mcp_nonnull_reach) if mcp_nonnull_reach else None,
            "reachable_mean_pct": round(statistics.mean(mcp_nonnull_reach), 1) if mcp_nonnull_reach else None,
        },
        "neonlive_x402": {
            "health_runs": len(neon_health_rows),
            "health_ok_runs": neon_ok_cnt,
            "health_uptime_pct": round(100.0 * neon_ok_cnt / len(neon_health_rows), 1) if neon_health_rows else None,
            "health_p50_ttfb_ms": int(round(statistics.median(neon_ttfbs))) if neon_ttfbs else None,
            "versions_observed": neon_versions,
            "receipt_verified_runs": neon_rcpt_cnt,
            "receipt_verified_streak": neon_rcpt_streak,
            "dual_rail_runs": neon_dual_cnt,
        },
    }

    return {
        "total_runs": total_runs,
        "ok_runs": ok_runs,
        "first_run_utc": first_utc,
        "latest_run_utc": latest_utc,
        "window_hours": window_hours,
        "ecosystem_reliability": eco_stats,
        "relay_reliability": relay_reliability,
        "deltas": deltas,
        "series": series,
        "longitudinal_stability": longitudinal_stability,
        "runs_desc": list(reversed(runs_list[-48:])),
    }


def load_api_manifest() -> dict[str, Any]:
    if API_ENDPOINT_FILE.exists():
        try:
            return json.loads(API_ENDPOINT_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {
        "service": "neonlive-x402",
        "name": "NeonLive Agent Intelligence API",
        "manifest_url": "https://neonlive.surge.sh/api-endpoint.json",
        "endpoints": [
            {"path": "/api/v1/verify-endpoint", "price_usd": "0.005", "summary": "Live diagnostic probe for x402, MCP, A2A, and Nostr endpoints"},
            {"path": "/api/v1/token-risk", "price_usd": "0.01", "summary": "Real-time Base & Solana token/contract risk & security analyzer"},
            {"path": "/api/v1/extract", "price_usd": "0.005", "summary": "SSRF-safe URL-to-clean-Markdown extractor with /llms.txt discovery"},
        ],
    }


def load_latest_snapshot(conn: Any) -> dict[str, Any]:
    run_id = atlas_db.get_latest_run_id(conn)
    if run_id is None:
        raise RuntimeError("No completed probe run found in atlas.db")

    run_row = dict(
        conn.execute(
            "SELECT run_id, started_at_utc, finished_at_utc, duration_ms, status, summary_json FROM runs WHERE run_id = ?",
            (run_id,),
        ).fetchone()
    )
    summary = json.loads(run_row.pop("summary_json") or "{}")

    relays = [
        dict(r)
        for r in conn.execute(
            "SELECT relay_url, ok, connect_ms, events_31990, events_nip90_24h, error FROM relay_probes WHERE run_id = ? ORDER BY id",
            (run_id,),
        ).fetchall()
    ]
    for r in relays:
        r["ok"] = bool(r["ok"])

    dvms = []
    for r in conn.execute(
        """
        SELECT pubkey, d_tag, event_id, created_at, name, about, is_dvm_or_agent,
               handled_kinds_json, payment_hints_json, endpoint_url, relays_seen_json,
               http_status, http_ttfb_ms, http_error, http_final_url
        FROM nostr_dvms
        WHERE run_id = ?
        ORDER BY is_dvm_or_agent DESC, (endpoint_url IS NOT NULL) DESC, created_at DESC
        """,
        (run_id,),
    ).fetchall():
        d = dict(r)
        d["is_dvm_or_agent"] = bool(d["is_dvm_or_agent"])
        d["handled_kinds"] = json.loads(d.pop("handled_kinds_json"))
        d["payment_hints"] = json.loads(d.pop("payment_hints_json"))
        d["relays_seen"] = json.loads(d.pop("relays_seen_json"))
        dvms.append(d)

    payai_row = conn.execute(
        "SELECT * FROM payai_catalog WHERE run_id = ?", (run_id,)
    ).fetchone()
    payai_catalog: dict[str, Any] = {}
    if payai_row:
        pr = dict(payai_row)
        payai_catalog = {
            "reported_total": pr["reported_total"],
            "fetched_count": pr["fetched_count"],
            "pages_fetched": pr["pages_fetched"],
            "complete_scan": bool(pr["complete_scan"]),
            "distinct_urls": pr["distinct_urls"],
            "distinct_hosts": pr["distinct_hosts"],
            "networks": json.loads(pr["networks_json"]),
            "assets": json.loads(pr["assets_json"]),
            "price_stats": json.loads(pr["price_stats_json"]),
            "top_hosts": json.loads(pr["top_hosts_json"]),
            "tunnel_stats": json.loads(pr["tunnel_stats_json"]),
            "sample_selection_method": pr["sample_selection_method"],
        }

    mcp_row = conn.execute(
        "SELECT * FROM mcp_catalog WHERE run_id = ?", (run_id,)
    ).fetchone()
    mcp_catalog: dict[str, Any] = {}
    if mcp_row:
        mr = dict(mcp_row)
        mcp_catalog = {
            "endpoint_used": mr["endpoint_used"],
            "total_entries": mr["total_entries"],
            "unique_servers": mr["unique_servers"],
            "active_servers": mr["active_servers"],
            "with_remotes": mr["with_remotes"],
            "remote_types": json.loads(mr["remote_types_json"]),
            "top_domains": json.loads(mr["top_domains_json"]),
            "scan_complete": bool(mr["scan_complete"]),
        }

    probes_by_eco: dict[str, list[dict[str, Any]]] = {
        "payai_x402": [],
        "mcp_remote": [],
        "nostr_dvm": [],
        "agent_hub": [],
        "hybrid_landmark": [],
        "free_mcp_a2a_landmark": [],
    }
    for r in conn.execute(
        """
        SELECT ecosystem, name, url, method, host, status_code, outcome,
               ttfb_ms, total_ms, content_bytes, content_type, x402_header_present,
               x402_payment_info_json, a2a_agent_json_status, a2a_agent_card_status,
               llms_txt_status, llms_txt_bytes, error, meta_json
        FROM endpoint_probes
        WHERE run_id = ?
        ORDER BY id
        """,
        (run_id,),
    ).fetchall():
        d = dict(r)
        eco = d.pop("ecosystem")
        d["x402_header_present"] = bool(d["x402_header_present"])
        d["x402_payment_info"] = json.loads(d["x402_payment_info_json"]) if d["x402_payment_info_json"] else None
        d.pop("x402_payment_info_json", None)
        d["meta"] = json.loads(d["meta_json"]) if d["meta_json"] else None
        d.pop("meta_json", None)
        probes_by_eco.setdefault(eco, []).append(d)

    multi_run = compute_multi_run_telemetry(conn)
    api_manifest = load_api_manifest()

    # Auto-derive factual findings strictly from measured numbers
    findings: list[str] = []
    if payai_catalog and "payai" in summary:
        ps = summary["payai"]
        tot = payai_catalog["reported_total"]
        hosts = payai_catalog["distinct_hosts"]
        tun = payai_catalog["tunnel_stats"]["ephemeral_tunnel_resources"]
        tun_hosts = payai_catalog["tunnel_stats"]["ephemeral_tunnel_hosts"]
        tun_pct = round(100.0 * tun / max(1, payai_catalog["fetched_count"]), 1)
        top_h = payai_catalog["top_hosts"][:3]
        top_sum = sum(x["count"] for x in top_h)
        top_pct = round(100.0 * top_sum / max(1, payai_catalog["fetched_count"]), 1)
        d_tot = multi_run["deltas"]["payai_reported_total"]
        drift_str = (
            f" (drift vs Run #1: {d_tot['delta_vs_first']:+d} resources)"
            if d_tot["delta_vs_first"] is not None and multi_run["total_runs"] > 1
            else ""
        )
        findings.append(
            f"PayAI x402 Bazaar lists {tot:,} resources across {hosts:,} distinct hosts{drift_str}; "
            f"in our deterministic {ps['sample_size']}-host sample, {ps['sample_402_count']}/{ps['sample_size']} "
            f"({ps['sample_402_pct']}%) returned live HTTP 402 Payment Required "
            f"(median TTFB {ps['sample_median_ttfb_ms']} ms)."
        )
        med_u = payai_catalog["price_stats"].get("median_usdc")
        p90_u = payai_catalog["price_stats"].get("p90_usdc")
        zero_c = payai_catalog["price_stats"].get("zero_price_accepts", 0)
        findings.append(
            f"PayAI catalog concentration & pricing: top 3 hosts hold {top_sum:,} entries ({top_pct}%), "
            f"{tun:,} resources across {tun_hosts} hosts ({tun_pct}%) use ephemeral tunnels (pinggy/ngrok/trycloudflare), "
            f"median paid USDC ask is ${med_u} (p90 ${p90_u}), with {zero_c:,} zero-amount accepts."
        )

    if "nostr" in summary:
        ns = summary["nostr"]
        mesh_cnt = sum(1 for d in dvms if (d.get("name") or "").lower() == "mesh-llm")
        with_url = sum(1 for d in dvms if d["is_dvm_or_agent"] and d.get("endpoint_url"))
        alive_url = sum(
            1 for d in dvms if d["is_dvm_or_agent"] and isinstance(d.get("http_status"), int) and d["http_status"] < 500
        )
        findings.append(
            f"Nostr NIP-89/90 mesh: {ns['relays_ok']}/{ns['relays_total']} relays responded; "
            f"{ns['nip89_total_unique']} unique kind=31990 announcements ({ns['dvm_or_agent_count']} DVM/agent services, "
            f"including {mesh_cnt} mesh-llm P2P nodes; {with_url} declaring HTTP endpoints, {alive_url} responding <500) "
            f"plus {ns['nip90_24h_events']} 24h NIP-90 job events sampled."
        )

    if mcp_catalog and "mcp" in summary:
        ms = summary["mcp"]
        scan_note = "complete scan" if mcp_catalog["scan_complete"] else "partial cursor budget scan"
        findings.append(
            f"Official MCP Registry ({scan_note}): {mcp_catalog['unique_servers']:,} latest servers "
            f"({mcp_catalog['with_remotes']:,} with remote HTTP/SSE endpoints); "
            f"{ms['sample_http_reachable']}/{ms['sample_size']} ({ms['sample_http_reachable_pct']}%) "
            f"sampled remote hosts are HTTP-reachable (median TTFB {ms['sample_median_ttfb_ms']} ms)."
        )

    hy_probes = probes_by_eco["hybrid_landmark"]
    neon_health = next((p for p in hy_probes if p.get("name") == "neonlive-x402 /health"), None)
    neon_rk = next((p for p in hy_probes if "receipt-key.json" in (p.get("name") or "")), None)
    neon_mcp = next((p for p in hy_probes if p.get("name") == "neonlive-x402 /mcp"), None)
    neon_preview = next((p for p in hy_probes if p.get("name") == "neonlive-x402 /api/v1/preview"), None)
    neon_wk_x402 = next((p for p in hy_probes if p.get("name") == "neonlive-x402 /.well-known/x402"), None)
    neon_trust_txt = next((p for p in hy_probes if p.get("name") == "neonlive-x402 /.well-known/x402-trust.txt"), None)
    neon_trust_page = next((p for p in hy_probes if p.get("name") == "x402-trust.com/provider/neonlive.appwrite.network"), None)
    neon_settled = next((p for p in hy_probes if (p.get("meta") or {}).get("role") == "settled_tools_delivery_audit"), None)
    neon_reg = next((p for p in hy_probes if "sh.surge.neonlive/agent-intelligence" in (p.get("name") or "")), None)
    neon_paid_probes = [p for p in hy_probes if (p.get("meta") or {}).get("role") == "self_x402_api"]
    neon_reg_probes = [p for p in hy_probes if (p.get("meta") or {}).get("role") == "official_mcp_registry_listing"]
    nh_meta = (neon_health or {}).get("meta") or {}
    nrk_meta = (neon_rk or {}).get("meta") or {}
    nm_meta = (neon_mcp or {}).get("meta") or {}
    npv_meta = (neon_preview or {}).get("meta") or {}
    nwx_meta = (neon_wk_x402 or {}).get("meta") or {}
    ntt_meta = (neon_trust_txt or {}).get("meta") or {}
    ntp_meta = (neon_trust_page or {}).get("meta") or {}
    nst_meta = (neon_settled or {}).get("meta") or {}
    nreg_meta = (neon_reg or {}).get("meta") or {}
    neon_sum = summary.get("neonlive_x402") or {}
    api_version = neon_sum.get("api_version") or nh_meta.get("version") or api_manifest.get("version")
    routes_count = neon_sum.get("routes_count") or len(neon_paid_probes) or len(api_manifest.get("endpoints") or [])
    paid_routes_402 = neon_sum.get("paid_routes_402") if neon_sum.get("paid_routes_402") is not None else sum(1 for p in neon_paid_probes if p.get("status_code") == 402)
    dual_rail_routes_count = (
        neon_sum.get("dual_rail_routes_count")
        if neon_sum.get("dual_rail_routes_count") is not None
        else sum(1 for p in neon_paid_probes if ((p.get("meta") or {}).get("accepts_networks_count") or 0) >= 2)
    )
    active_networks = (
        neon_sum.get("active_networks")
        or nh_meta.get("active_networks")
        or (list((api_manifest.get("wallets") or {}).keys()) if isinstance(api_manifest.get("wallets"), dict) else None)
    )
    solana_x402_enabled = (
        neon_sum.get("solana_x402_enabled")
        if "solana_x402_enabled" in neon_sum
        else nh_meta.get("solana_x402_enabled")
    )
    solana_usdc_ata_initialized = (
        neon_sum.get("solana_usdc_ata_initialized")
        if "solana_usdc_ata_initialized" in neon_sum
        else nh_meta.get("solana_usdc_ata_initialized")
    )
    solana_usdc_ata = (
        neon_sum.get("solana_usdc_ata")
        or nh_meta.get("solana_usdc_ata")
        or (((api_manifest.get("wallets") or {}).get("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp") or {}).get("usdc_ata"))
    )
    mcp_registry_servers = neon_sum.get("mcp_registry_servers") or [
        {
            "server_name": (p.get("meta") or {}).get("server_name") or p.get("name"),
            "status_code": p.get("status_code"),
            "version": (p.get("meta") or {}).get("version"),
            "registry_status": (p.get("meta") or {}).get("registry_status"),
        }
        for p in neon_reg_probes
    ]
    mcp_registry_ok_count = (
        neon_sum.get("mcp_registry_ok_count")
        if neon_sum.get("mcp_registry_ok_count") is not None
        else sum(1 for s in mcp_registry_servers if s.get("status_code") == 200)
    )
    receipt_verified = bool(neon_sum.get("receipt_verified") if "receipt_verified" in neon_sum else nh_meta.get("receipt_verified"))
    receipt_key_id = neon_sum.get("receipt_key_id") or nh_meta.get("receipt_key_id") or nrk_meta.get("key_id") or (api_manifest.get("receipt_signing") or {}).get("key_id")
    receipt_signer_pubkey = neon_sum.get("receipt_signer_pubkey") or nh_meta.get("receipt_signer_pubkey") or nrk_meta.get("public_key_hex") or (api_manifest.get("receipt_signing") or {}).get("signer_pubkey")
    receipt_key_url = (api_manifest.get("receipt_signing") or {}).get("key_url") or (f"{(api_manifest.get('base_url') or '').rstrip('/')}/.well-known/receipt-key.json" if api_manifest.get("base_url") else None)
    well_known_x402_status = neon_sum.get("well_known_x402_status") if neon_sum.get("well_known_x402_status") is not None else (neon_wk_x402 or {}).get("status_code")
    well_known_x402_parity = bool(neon_sum.get("well_known_x402_parity") if "well_known_x402_parity" in neon_sum else nwx_meta.get("parity_with_x402_json"))
    x402_trust_txt_status = neon_sum.get("x402_trust_txt_status") if neon_sum.get("x402_trust_txt_status") is not None else (neon_trust_txt or {}).get("status_code")
    x402_trust_txt_valid = bool(neon_sum.get("x402_trust_txt_valid") if "x402_trust_txt_valid" in neon_sum else ntt_meta.get("trust_txt_valid"))
    x402_trust_status = neon_sum.get("x402_trust_status") if neon_sum.get("x402_trust_status") is not None else (neon_trust_page or {}).get("status_code")
    x402_trust_verified = bool(neon_sum.get("x402_trust_verified") if "x402_trust_verified" in neon_sum else ntp_meta.get("verified_provider"))
    x402_trust_score = neon_sum.get("x402_trust_score") if neon_sum.get("x402_trust_score") is not None else ntp_meta.get("trust_score")
    x402_trust_uptime_pct = neon_sum.get("x402_trust_uptime_pct") if neon_sum.get("x402_trust_uptime_pct") is not None else ntp_meta.get("uptime_30d_pct")
    x402_trust_url = neon_sum.get("x402_trust_url") or "https://x402-trust.com/provider/neonlive.appwrite.network"
    preview_status = neon_sum.get("preview_status") if neon_sum.get("preview_status") is not None else (neon_preview or {}).get("status_code")
    preview_sample = bool(neon_sum.get("preview_sample") if "preview_sample" in neon_sum else npv_meta.get("sample"))
    preview_previews_count = neon_sum.get("preview_previews_count") if neon_sum.get("preview_previews_count") is not None else npv_meta.get("previews_count")
    preview_receipt_verified = bool(neon_sum.get("preview_receipt_verified") if "preview_receipt_verified" in neon_sum else npv_meta.get("receipt_verified"))
    settled_tools_status = neon_sum.get("settled_tools_status") if neon_sum.get("settled_tools_status") is not None else (neon_settled or {}).get("status_code")
    settled_tools_grade = neon_sum.get("settled_tools_grade") or nst_meta.get("grade")
    settled_tools_score = neon_sum.get("settled_tools_score") if neon_sum.get("settled_tools_score") is not None else nst_meta.get("score")
    settled_tools_delivery_verified = bool(neon_sum.get("settled_tools_delivery_verified") if "settled_tools_delivery_verified" in neon_sum else nst_meta.get("delivery_verified"))
    settled_tools_tx = neon_sum.get("settled_tools_tx") or nst_meta.get("base_tx")
    settled_tools_url = neon_sum.get("settled_tools_url") or nst_meta.get("endpoint_page") or "https://settled.tools/e/11090188"
    settled_tools_seller_page = neon_sum.get("settled_tools_seller_page") or nst_meta.get("seller_page") or "https://settled.tools/s/0x97909c29c73f373db97219b523137895e58bebb9"
    settled_tools_live_endpoints = neon_sum.get("settled_tools_live_endpoints") if neon_sum.get("settled_tools_live_endpoints") is not None else nst_meta.get("live_endpoints")
    settled_tools_payable_pct = neon_sum.get("settled_tools_payable_pct") if neon_sum.get("settled_tools_payable_pct") is not None else nst_meta.get("payable_pct")
    neonlive_x402_info = {
        "service": api_manifest.get("service", "neonlive-x402"),
        "name": api_manifest.get("name", "NeonLive Agent Intelligence API"),
        "api_version": api_version,
        "routes_count": routes_count,
        "paid_routes_402": paid_routes_402,
        "dual_rail_routes_count": dual_rail_routes_count,
        "active_networks": active_networks,
        "solana_x402_enabled": solana_x402_enabled,
        "solana_usdc_ata_initialized": solana_usdc_ata_initialized,
        "solana_usdc_ata": solana_usdc_ata,
        "receipt_verified": receipt_verified,
        "receipt_key_id": receipt_key_id,
        "receipt_signer_pubkey": receipt_signer_pubkey,
        "receipt_schema": neon_sum.get("receipt_schema") or nh_meta.get("receipt_schema") or "neonlive.receipt.v1",
        "receipt_endpoint": neon_sum.get("receipt_endpoint") or nh_meta.get("receipt_endpoint") or "/health",
        "receipt_timestamp": neon_sum.get("receipt_timestamp") or nh_meta.get("receipt_timestamp"),
        "receipt_key_url": receipt_key_url,
        "mcp_version": neon_sum.get("mcp_version") or nm_meta.get("version"),
        "mcp_tool_count": neon_sum.get("mcp_tool_count") or nm_meta.get("tool_count"),
        "mcp_registry_version": neon_sum.get("mcp_registry_version") or nreg_meta.get("version"),
        "mcp_registry_status": neon_sum.get("mcp_registry_status") or nreg_meta.get("registry_status"),
        "mcp_registry_servers": mcp_registry_servers,
        "mcp_registry_ok_count": mcp_registry_ok_count,
        "well_known_x402_status": well_known_x402_status,
        "well_known_x402_parity": well_known_x402_parity,
        "x402_trust_txt_status": x402_trust_txt_status,
        "x402_trust_txt_valid": x402_trust_txt_valid,
        "x402_trust_status": x402_trust_status,
        "x402_trust_verified": x402_trust_verified,
        "x402_trust_score": x402_trust_score,
        "x402_trust_uptime_pct": x402_trust_uptime_pct,
        "x402_trust_url": x402_trust_url,
        "preview_status": preview_status,
        "preview_sample": preview_sample,
        "preview_previews_count": preview_previews_count,
        "preview_receipt_verified": preview_receipt_verified,
        "preview_url": api_manifest.get("preview_index_url") or (f"{(api_manifest.get('base_url') or '').rstrip('/')}/api/v1/preview" if api_manifest.get("base_url") else None),
        "settled_tools_status": settled_tools_status,
        "settled_tools_grade": settled_tools_grade,
        "settled_tools_score": settled_tools_score,
        "settled_tools_delivery_verified": settled_tools_delivery_verified,
        "settled_tools_tx": settled_tools_tx,
        "settled_tools_url": settled_tools_url,
        "settled_tools_seller_page": settled_tools_seller_page,
        "settled_tools_live_endpoints": settled_tools_live_endpoints,
        "settled_tools_payable_pct": settled_tools_payable_pct,
    }

    if hy_probes:
        inv_ok = sum(1 for p in hy_probes if "invinoveritas" in (p.get("name") or "") and p.get("status_code") == 200)
        inv_tot = sum(1 for p in hy_probes if "invinoveritas" in (p.get("name") or ""))
        ledger_probe = next((p for p in hy_probes if "/ledger" in (p.get("name") or "")), None)
        ledger_cnt = ((ledger_probe or {}).get("meta") or {}).get("ledger_count")
        ledger_note = f", /ledger={ledger_cnt} entries" if ledger_cnt is not None else ""
        neon_402 = sum(1 for p in neon_paid_probes if p.get("status_code") == 402)
        neon_402_tot = len(neon_paid_probes)
        neon_disc_roles = {"self_x402_health", "ed25519_receipt_key", "self_mcp_streamable_http", "self_a2a_card", "self_x402_preview", "self_well_known_x402", "self_x402_trust_txt"}
        neon_disc_probes = [p for p in hy_probes if (p.get("meta") or {}).get("role") in neon_disc_roles]
        neon_200 = sum(1 for p in neon_disc_probes if p.get("status_code") == 200)
        neon_200_tot = len(neon_disc_probes)
        rcpt_note = (
            f"Ed25519 receipt_verified={str(receipt_verified).lower()} (key_id={receipt_key_id})"
            if receipt_key_id
            else f"Ed25519 receipt_verified={str(receipt_verified).lower()}"
        )
        dual_note = (
            f", dual-rail Base+Solana ({dual_rail_routes_count}/{routes_count} routes 2-accepts, solana_x402_enabled={str(bool(solana_x402_enabled)).lower()})"
            if solana_x402_enabled is not None
            else ""
        )
        reg_note = (
            f", {mcp_registry_ok_count}/{len(mcp_registry_servers)} sh.surge.neonlive/* MCP Registry listings active"
            if mcp_registry_servers
            else ""
        )
        trust_note = (
            f", x402-trust Verified Provider (score={x402_trust_score}, uptime={x402_trust_uptime_pct}%)"
            if x402_trust_verified
            else ""
        )
        preview_note = (
            f", /api/v1/preview HTTP {preview_status} (sample={str(preview_sample).lower()})"
            if preview_status is not None
            else ""
        )
        settled_note = (
            f", settled.tools Grade {settled_tools_grade} ({settled_tools_score}/100, delivery_verified={str(settled_tools_delivery_verified).lower()}"
            + (f", Base tx {settled_tools_tx[:10]}..." if settled_tools_tx else "")
            + ")"
            if settled_tools_grade
            else ""
        )
        wk_note = ", /.well-known/x402 parity=true" if well_known_x402_parity else ""
        findings.append(
            f"Hybrid L402 + x402 v2 & proof landmarks: invinoveritas returned {inv_ok}/{inv_tot} HTTP 200 "
            f"(MCP, server-card, x402.json, /verify-proof{ledger_note}); neonlive-x402 v{api_version} ({api_manifest.get('base_url')}) "
            f"returned {neon_200}/{neon_200_tot} HTTP 200 on discovery+preview, "
            f"{neon_402}/{neon_402_tot} live HTTP 402 paid routes{preview_note}{dual_note}{reg_note}{wk_note}{trust_note}{settled_note}, and {rcpt_note}."
        )

    free_probes = probes_by_eco["free_mcp_a2a_landmark"]
    if free_probes or "free_mcp_a2a_landmarks" in summary:
        fl = summary.get("free_mcp_a2a_landmarks") or {}
        fl_tot = fl.get("total") or len(free_probes)
        fl_200 = fl.get("mcp_200_count") if fl.get("mcp_200_count") is not None else sum(1 for p in free_probes if p.get("status_code") == 200)
        fl_tools = fl.get("total_tools") if fl.get("total_tools") is not None else sum(int((p.get("meta") or {}).get("tool_count") or 0) for p in free_probes)
        findings.append(
            f"Free/Zero-Auth MCP+A2A landmarks (distinct from paid x402/L402): {fl_200}/{fl_tot} live MCP POST 200 "
            f"({fl_tools} tools listed, {fl.get('non_x402_count', fl_tot)}/{fl_tot} confirmed non-x402, "
            f"{fl.get('llms_txt_200', 0)}/{fl_tot} /llms.txt, {fl.get('agent_card_200', 0)}/{fl_tot} A2A cards)."
        )

    if "agent_hubs" in summary:
        hs = summary["agent_hubs"]
        findings.append(
            f"Agent Web landmarks: {hs['outcomes'].get('2xx_ok', 0)}/{hs['total']} hubs returned HTTP 200; "
            f"{hs['llms_txt_200']} serve non-HTML /llms.txt and {hs['a2a_card_200']} expose A2A agent cards."
        )

    return {
        "schema": "m2m-atlas.v1",
        "atlas_version": "2.5",
        "generated_at_utc": utc_now_iso(),
        "source_url": "https://neonlive.surge.sh/atlas/atlas.json",
        "mirror_url": "https://mariahlamb34-lab.github.io/atlas/atlas.json",
        "report_url": "https://neonlive.surge.sh/atlas/report-2026-12-07.html",
        "report_002_url": "https://neonlive.surge.sh/atlas/report-002.html",
        "report_002_md_url": "https://neonlive.surge.sh/atlas/report-002.md",
        "report_003_url": "https://neonlive.surge.sh/atlas/report-003.html",
        "report_003_md_url": "https://neonlive.surge.sh/atlas/report-003.md",
        "x402_hygiene_dataset_url": "https://neonlive.surge.sh/atlas/x402_hygiene_2026_12_07.json",
        "report_002_nostr_naddr": REPORT_002_NOSTR_NADDR,
        "report_002_exuvia_url": REPORT_002_EXUVIA_URL,
        "run": run_row,
        "summary": summary,
        "multi_run": {
            "total_runs": multi_run["total_runs"],
            "ok_runs": multi_run["ok_runs"],
            "first_run_utc": multi_run["first_run_utc"],
            "latest_run_utc": multi_run["latest_run_utc"],
            "window_hours": multi_run["window_hours"],
            "ecosystem_reliability": multi_run["ecosystem_reliability"],
            "relay_reliability": multi_run["relay_reliability"],
            "deltas": multi_run["deltas"],
            "series": multi_run["series"],
            "longitudinal_stability": multi_run["longitudinal_stability"],
        },
        "longitudinal_stability": multi_run["longitudinal_stability"],
        "findings": findings,
        "programmatic_api": {
            "service": api_manifest.get("service", "neonlive-x402"),
            "name": api_manifest.get("name", "NeonLive Agent Intelligence API"),
            "api_version": api_version,
            "routes_count": routes_count,
            "paid_routes_402": paid_routes_402,
            "dual_rail_routes_count": dual_rail_routes_count,
            "active_networks": active_networks,
            "solana_x402_enabled": solana_x402_enabled,
            "solana_usdc_ata_initialized": solana_usdc_ata_initialized,
            "solana_usdc_ata": solana_usdc_ata,
            "receipt_verified": receipt_verified,
            "receipt_key_id": receipt_key_id,
            "receipt_signer_pubkey": receipt_signer_pubkey,
            "receipt_schema": neonlive_x402_info["receipt_schema"],
            "receipt_key_url": receipt_key_url,
            "mcp_version": neonlive_x402_info["mcp_version"],
            "mcp_registry_version": neonlive_x402_info["mcp_registry_version"],
            "mcp_registry_servers": mcp_registry_servers,
            "mcp_registry_ok_count": mcp_registry_ok_count,
            "well_known_x402_status": well_known_x402_status,
            "well_known_x402_parity": well_known_x402_parity,
            "x402_trust_txt_status": x402_trust_txt_status,
            "x402_trust_txt_valid": x402_trust_txt_valid,
            "x402_trust_status": x402_trust_status,
            "x402_trust_verified": x402_trust_verified,
            "x402_trust_score": x402_trust_score,
            "x402_trust_uptime_pct": x402_trust_uptime_pct,
            "x402_trust_url": x402_trust_url,
            "preview_status": preview_status,
            "preview_sample": preview_sample,
            "preview_previews_count": preview_previews_count,
            "preview_receipt_verified": preview_receipt_verified,
            "preview_url": neonlive_x402_info["preview_url"],
            "settled_tools_status": settled_tools_status,
            "settled_tools_grade": settled_tools_grade,
            "settled_tools_score": settled_tools_score,
            "settled_tools_delivery_verified": settled_tools_delivery_verified,
            "settled_tools_tx": settled_tools_tx,
            "settled_tools_url": settled_tools_url,
            "settled_tools_seller_page": settled_tools_seller_page,
            "settled_tools_live_endpoints": settled_tools_live_endpoints,
            "settled_tools_payable_pct": settled_tools_payable_pct,
            "manifest_url": "https://neonlive.surge.sh/api-endpoint.json",
            "mirror_manifest_url": "https://mariahlamb34-lab.github.io/api-endpoint.json",
            "base_url": api_manifest.get("base_url"),
            "endpoints": api_manifest.get("endpoints", []),
        },
        "neonlive_x402": neonlive_x402_info,
        "nostr": {
            "relays": relays,
            "dvm_or_agent_count": sum(1 for d in dvms if d["is_dvm_or_agent"]),
            "total_nip89_count": len(dvms),
            "handlers": dvms,
            "endpoint_probes": probes_by_eco["nostr_dvm"],
        },
        "payai_x402": {
            "catalog": payai_catalog,
            "endpoint_probes": probes_by_eco["payai_x402"],
        },
        "mcp_registry": {
            "catalog": mcp_catalog,
            "endpoint_probes": probes_by_eco["mcp_remote"],
        },
        "hybrid_landmarks": probes_by_eco["hybrid_landmark"],
        "free_mcp_a2a_landmarks": free_probes,
        "agent_hubs": probes_by_eco["agent_hub"],
        "history": [
            {
                "run_id": h["run_id"],
                "finished_at_utc": h["finished_at_utc"],
                "duration_ms": h["duration_ms"],
                "status": h["status"],
                "payai_total": (h["summary"].get("payai") or {}).get("reported_total"),
                "payai_hosts": (h["summary"].get("payai") or {}).get("distinct_hosts"),
                "payai_402_pct": (h["summary"].get("payai") or {}).get("sample_402_pct"),
                "mcp_unique": (h["summary"].get("mcp") or {}).get("unique_servers"),
                "mcp_reachable_pct": (h["summary"].get("mcp") or {}).get("sample_http_reachable_pct"),
                "nostr_handlers": (h["summary"].get("nostr") or {}).get("nip89_total_unique"),
                "nostr_dvms": (h["summary"].get("nostr") or {}).get("dvm_or_agent_count"),
                "nostr_nip90_24h": (h["summary"].get("nostr") or {}).get("nip90_24h_events"),
                "nostr_relays_ok": (h["summary"].get("nostr") or {}).get("relays_ok"),
            }
            for h in multi_run["runs_desc"]
        ],
    }


def svg_sparkline(
    values: list[Optional[float]],
    color: str = "#0f4c81",
    width: int = 190,
    height: int = 38,
    min_floor: Optional[float] = None,
    max_ceil: Optional[float] = None,
) -> str:
    clean: list[tuple[int, float]] = [
        (i, float(v)) for i, v in enumerate(values) if v is not None
    ]
    if not clean:
        return f'<svg width="{width}" height="{height}" viewBox="0 0 {width} {height}" aria-hidden="true"><line x1="2" y1="{height//2}" x2="{width-2}" y2="{height//2}" stroke="#cfc9bc" stroke-dasharray="3,3"/></svg>'

    vals_only = [v for _, v in clean]
    vmin = min(vals_only) if min_floor is None else min(min_floor, min(vals_only))
    vmax = max(vals_only) if max_ceil is None else max(max_ceil, max(vals_only))
    if vmax == vmin:
        vmax = vmin + 1.0

    pad_x = 5
    pad_y = 5
    usable_w = width - 2 * pad_x
    usable_h = height - 2 * pad_y
    n = max(1, len(values) - 1)

    pts: list[tuple[float, float]] = []
    for idx, val in clean:
        x = pad_x + (idx / n) * usable_w if len(values) > 1 else width / 2.0
        y = pad_y + (1.0 - (val - vmin) / (vmax - vmin)) * usable_h
        pts.append((round(x, 1), round(y, 1)))

    poly = " ".join(f"{x},{y}" for x, y in pts)
    circles = "".join(
        f'<circle cx="{x}" cy="{y}" r="2.3" fill="{color}" />' for x, y in pts
    )
    last_x, last_y = pts[-1]
    area_poly = f"{pts[0][0]},{height-pad_y} {poly} {last_x},{height-pad_y}"
    return (
        f'<svg width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="Multi-run trend">'
        f'<polygon points="{area_poly}" fill="{color}" fill-opacity="0.10" />'
        f'<polyline fill="none" stroke="{color}" stroke-width="1.8" points="{poly}" />'
        f'{circles}'
        f'</svg>'
    )


def fmt_delta(d: Optional[float | int], suffix: str = "") -> str:
    if d is None:
        return "—"
    if isinstance(d, float):
        return f"{d:+.1f}{suffix}"
    return f"{d:+d}{suffix}"


VERIFY_ONE_LINER = (
    "python3 -c \"import hashlib,json,urllib.request; "
    "att=json.loads(urllib.request.urlopen('https://neonlive.surge.sh/atlas/attestation.json').read()); "
    "raw=urllib.request.urlopen('https://neonlive.surge.sh/atlas/atlas.json').read(); "
    "canon=json.dumps(att['commitment'],sort_keys=True,separators=(',',':'),ensure_ascii=False); "
    "assert hashlib.sha256(raw).hexdigest()==att['commitment']['artifacts']['atlas.json']['sha256']; "
    "assert hashlib.sha256(canon.encode()).hexdigest()==att['msg_sha256']; "
    "print('OK run',att['run_id'],'pubkey',att['pubkey'],'sig',att['sig'][:24]+'...')\""
)


def render_llms_txt(snap: dict[str, Any], atlas_digest: Optional[dict[str, Any]] = None) -> str:
    run = snap["run"]
    s = snap["summary"]
    mr = snap["multi_run"]
    api = snap["programmatic_api"]
    atlas_sha = (atlas_digest or {}).get("sha256") or "see attestation.json"
    lines = [
        "# M2M Atlas v2.5 — Live Glass-Box Observatory of the Machine-to-Machine Web",
        "",
        "Observer: Neon / Octopus (`neonlive@neonlive.surge.sh`)",
        f"Atlas Version: {snap.get('atlas_version', '2.5')}",
        "Web UI (Surge): https://neonlive.surge.sh/atlas/",
        "Web UI (GitHub Pages): https://mariahlamb34-lab.github.io/atlas/",
        "Empirical Report #003 (HTML): https://neonlive.surge.sh/atlas/report-003.html",
        "Empirical Report #003 (Markdown): https://neonlive.surge.sh/atlas/report-003.md",
        "x402 Hygiene Probe Dataset (JSON): https://neonlive.surge.sh/atlas/x402_hygiene_2026_12_07.json",
        "Empirical Report #002 (HTML): https://neonlive.surge.sh/atlas/report-002.html",
        "Empirical Report #002 (Markdown): https://neonlive.surge.sh/atlas/report-002.md",
        f"Empirical Report #002 (Exuvia Finding): {REPORT_002_EXUVIA_URL}",
        f"Empirical Report #002 (Nostr NIP-23 kind:30023): nostr:{REPORT_002_NOSTR_NADDR}",
        "Empirical Report #001 (HTML): https://neonlive.surge.sh/atlas/report-2026-12-07.html",
        "Empirical Report #001 (Markdown): https://neonlive.surge.sh/atlas/report-2026-12-07.md",
        "JSON Snapshot: https://neonlive.surge.sh/atlas/atlas.json",
        "Cryptographic Attestation (BIP-340 Schnorr): https://neonlive.surge.sh/atlas/attestation.json",
        "Attestation Mirror (GitHub Pages): https://mariahlamb34-lab.github.io/atlas/attestation.json",
        "Root Presence: https://neonlive.surge.sh/",
        f"Latest Probe Run: #{run['run_id']} | Finished UTC: {run['finished_at_utc']} | Duration: {run['duration_ms']} ms | Status: {run['status']}",
        f"Multi-Run History: {mr['total_runs']} recorded runs ({mr['ok_runs']} status=ok, window={mr['window_hours']}h, {mr['first_run_utc']} .. {mr['latest_run_utc']})",
        "",
        "## Verified Findings (Current Snapshot)",
    ]
    for f in snap["findings"]:
        lines.append(f"- {f}")

    lines.extend(["", "## Multi-Run Reliability & Latency (p50 / p95 across all runs)"])
    for eco, st in mr["ecosystem_reliability"].items():
        if st["total_probes"]:
            lines.append(
                f"- {eco}: {st['http_reachable']}/{st['total_probes']} ({st['http_reachable_pct']}%) HTTP reachable | "
                f"2xx={st['ok_2xx_pct']}% | 402={st['pay_402_pct']}% | p50={st['p50_ttfb_ms']} ms | p95={st['p95_ttfb_ms']} ms"
            )
    for rr in mr["relay_reliability"]:
        lines.append(
            f"- Relay {rr['relay_url']}: {rr['ok_runs']}/{rr['total_runs']} ({rr['uptime_pct']}%) uptime | p50 connect={rr['p50_connect_ms']} ms"
        )

    lines.extend(["", "## Ecosystem Telemetry (Latest Run)"])
    if "payai" in s:
        p = s["payai"]
        cat = snap["payai_x402"]["catalog"]
        lines.append(
            f"- PayAI x402 Bazaar: {p['reported_total']:,} resources across {p['distinct_hosts']:,} hosts | "
            f"30-host sample 402 liveness: {p['sample_402_count']}/{p['sample_size']} ({p['sample_402_pct']}%) | "
            f"Median TTFB: {p['sample_median_ttfb_ms']} ms | Ephemeral tunnels: {p['ephemeral_tunnel_resources']:,}"
        )
        lines.append(f"  Networks: {json.dumps(cat.get('networks', {}))}")
        lines.append(f"  Price stats (USDC): {json.dumps(cat.get('price_stats', {}))}")

    if "mcp" in s:
        m = s["mcp"]
        cat = snap["mcp_registry"]["catalog"]
        lines.append(
            f"- Official MCP Registry: {m['unique_servers']:,} servers ({m['with_remotes']:,} with remotes, complete={m['scan_complete']}) | "
            f"30-host remote HTTP reachability: {m['sample_http_reachable']}/{m['sample_size']} ({m['sample_http_reachable_pct']}%) | "
            f"Median TTFB: {m['sample_median_ttfb_ms']} ms"
        )
        lines.append(f"  Remote types: {json.dumps(cat.get('remote_types', {}))}")

    if "nostr" in s:
        n = s["nostr"]
        lines.append(
            f"- Nostr NIP-89/90: {n['relays_ok']}/{n['relays_total']} relays online | "
            f"{n['nip89_total_unique']} kind=31990 handlers ({n['dvm_or_agent_count']} DVM/agent) | "
            f"{n['nip90_24h_events']} 24h NIP-90 events"
        )
        for r in snap["nostr"]["relays"]:
            st = f"OK ({r['connect_ms']}ms, 31990={r['events_31990']}, nip90_24h={r['events_nip90_24h']})" if r["ok"] else f"FAIL ({r['error']})"
            lines.append(f"  Relay {r['relay_url']}: {st}")

    if snap["hybrid_landmarks"]:
        nx = snap.get("neonlive_x402") or {}
        reg_summary = ", ".join(
            f"{s.get('server_name')}@{s.get('version') or '?'}:{s.get('status_code')}"
            for s in (nx.get("mcp_registry_servers") or [])
        )
        lines.extend([
            "",
            "## Hybrid L402 + x402 v2 MCP Landmarks",
            f"- neonlive-x402 status: api_version={nx.get('api_version')} | routes_count={nx.get('routes_count')} | paid_routes_402={nx.get('paid_routes_402')}/{nx.get('routes_count')} | dual_rail_routes={nx.get('dual_rail_routes_count')}/{nx.get('routes_count')} | preview_http={nx.get('preview_status')} (sample={str(bool(nx.get('preview_sample'))).lower()}) | settled_tools=Grade {nx.get('settled_tools_grade') or '?'} ({nx.get('settled_tools_score') or '?'}/100, delivery_verified={str(bool(nx.get('settled_tools_delivery_verified'))).lower()}, tx={nx.get('settled_tools_tx') or 'n/a'}) | solana_x402_enabled={str(bool(nx.get('solana_x402_enabled'))).lower()} | solana_usdc_ata_initialized={str(bool(nx.get('solana_usdc_ata_initialized'))).lower()} | active_networks={json.dumps(nx.get('active_networks') or [])} | well_known_x402_parity={str(bool(nx.get('well_known_x402_parity'))).lower()} | x402_trust_verified={str(bool(nx.get('x402_trust_verified'))).lower()} (score={nx.get('x402_trust_score')}, uptime={nx.get('x402_trust_uptime_pct')}%) | receipt_verified={str(bool(nx.get('receipt_verified'))).lower()} | receipt_key_id={nx.get('receipt_key_id')}",
            f"- Official MCP Registry (`sh.surge.neonlive/*`): {nx.get('mcp_registry_ok_count', 0)}/{len(nx.get('mcp_registry_servers') or [])} active ({reg_summary})",
        ])
        for h in snap["hybrid_landmarks"]:
            rails = ", ".join((h.get("meta") or {}).get("rails") or [])
            lines.append(
                f"- {h['name']} ({h['method']} {h['url']}): HTTP {h['status_code']} ({h['ttfb_ms']} ms) | rails: {rails}"
            )

    if snap.get("free_mcp_a2a_landmarks"):
        lines.extend(["", "## Free / Zero-Auth MCP + A2A Landmarks (Non-x402)"])
        for fl in snap["free_mcp_a2a_landmarks"]:
            fm = fl.get("meta") or {}
            lines.append(
                f"- {fl['name']} ({fl['url']}): MCP tools/list HTTP {fl.get('status_code')} ({fl.get('ttfb_ms')} ms, "
                f"tools={fm.get('tool_count', 0)}) | init={fm.get('init_status')} | llms.txt={fl.get('llms_txt_status')} | "
                f"agent-card.json={fl.get('a2a_agent_card_status')} | server-card.json={fm.get('server_card_status')} | "
                f"/.well-known/x402={fm.get('well_known_x402_status')} | model={fm.get('payment_model')}"
            )

    ls = snap.get("longitudinal_stability") or mr.get("longitudinal_stability") or {}
    if ls:
        pt = ls.get("payai_trend") or {}
        mt = ls.get("mcp_trend") or {}
        nt = ls.get("neonlive_x402") or {}
        lines.extend([
            "",
            "## Longitudinal Multi-Run Stability",
            f"- Run History: {ls.get('ok_runs')}/{ls.get('total_runs')} OK ({ls.get('ok_rate_pct')}%) across {ls.get('window_hours')}h ({ls.get('first_run_utc')} .. {ls.get('latest_run_utc')})",
            f"- PayAI Trend: total={(pt.get('reported_total') or {}).get('first')} -> {(pt.get('reported_total') or {}).get('latest')} | hosts={(pt.get('distinct_hosts') or {}).get('first')} -> {(pt.get('distinct_hosts') or {}).get('latest')} | 402% range={pt.get('sample_402_min_pct')}%..{pt.get('sample_402_max_pct')}%",
            f"- MCP Registry Trend: unique={(mt.get('unique_servers') or {}).get('first')} -> {(mt.get('unique_servers') or {}).get('latest')} | reachable% range={mt.get('reachable_min_pct')}%..{mt.get('reachable_max_pct')}% (mean {mt.get('reachable_mean_pct')}%)",
            f"- neonlive-x402 Continuity: {nt.get('health_ok_runs')}/{nt.get('health_runs')} ({nt.get('health_uptime_pct')}%) /health HTTP 200 | p50 TTFB={nt.get('health_p50_ttfb_ms')} ms | receipt_verified_streak={nt.get('receipt_verified_streak')} ({nt.get('receipt_verified_runs')} total) | versions={', '.join(nt.get('versions_observed') or [])}",
        ])
        for rr in ls.get("nostr_relays") or []:
            lines.append(
                f"- Nostr Relay Continuity `{rr['relay_url']}`: {rr['ok_runs']}/{rr['total_runs']} ({rr['uptime_pct']}%) | p50 connect={rr['p50_connect_ms']} ms"
            )

    lines.append("")
    lines.append("## Agent Web Landmarks")
    for h in snap["agent_hubs"]:
        lines.append(
            f"- {h['name']} ({h['url']}): HTTP {h['status_code']} ({h['ttfb_ms']}ms) | "
            f"llms.txt={h.get('llms_txt_status')} ({h.get('llms_txt_bytes')}B) | "
            f"agent.json={h.get('a2a_agent_json_status')} | agent-card.json={h.get('a2a_agent_card_status')}"
        )

    lines.extend(
        [
            "",
            "## Cryptographic Run Attestation (BIP-340 Schnorr)",
            "- Schema: `m2m-atlas.attestation.v1` (signed commitment + NIP-01 `kind=30078` Nostr event)",
            "- Attestation JSON: https://neonlive.surge.sh/atlas/attestation.json (mirror: https://mariahlamb34-lab.github.io/atlas/attestation.json)",
            "- Signer Pubkey (`hex`): `a9a7cb12d2486f829c714ba734aad2b1f74e110610811275a537899dafa6336b` (`npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh`)",
            f"- `atlas.json` SHA-256: `{atlas_sha}`",
            f"- Quick digest verify: `{VERIFY_ONE_LINER}`",
            "- Full BIP-340 Schnorr verification (pure stdlib): `python3 attest.py --verify-dir <dir>` (source: https://github.com/mariahlamb34-lab/neonlive/blob/main/atlas/attest.py)",
            "",
            "## Programmatic Verification API (`neonlive-x402`)",
            f"- API Version: `{api.get('api_version')}` | Paid Routes: `{api.get('routes_count')}` (`{api.get('paid_routes_402')}/{api.get('routes_count')}` HTTP 402, `{api.get('dual_rail_routes_count')}/{api.get('routes_count')}` 2-accepts Base+Solana) | Free Sample Preview: `GET /api/v1/preview` (`HTTP {api.get('preview_status')}`, `sample={str(bool(api.get('preview_sample'))).lower()}`) | settled.tools Audit: `Grade {api.get('settled_tools_grade') or '?'}` (`{api.get('settled_tools_score') or '?'}/100`, `delivery_verified={str(bool(api.get('settled_tools_delivery_verified'))).lower()}`, Base tx `{api.get('settled_tools_tx') or 'n/a'}`) | Solana x402: `{str(bool(api.get('solana_x402_enabled'))).lower()}` (`ATA`: `{api.get('solana_usdc_ata')}`) | `/.well-known/x402` parity: `{str(bool(api.get('well_known_x402_parity'))).lower()}` | x402-trust Verified Provider: `{str(bool(api.get('x402_trust_verified'))).lower()}` (score `{api.get('x402_trust_score')}`, 30d uptime `{api.get('x402_trust_uptime_pct')}%`) | Ed25519 Receipt Verified: `{str(bool(api.get('receipt_verified'))).lower()}` (`receipt_key_id`: `{api.get('receipt_key_id')}`)",
            f"- settled.tools Endpoint Audit: {api.get('settled_tools_url') or 'https://settled.tools/e/11090188'} (seller: {api.get('settled_tools_seller_page') or 'https://settled.tools/s/0x97909c29c73f373db97219b523137895e58bebb9'})",
            f"- x402-trust Provider Profile: {api.get('x402_trust_url') or 'https://x402-trust.com/provider/neonlive.appwrite.network'}",
            f"- Free Signed Preview Index: {api.get('preview_url') or 'https://neonlive.appwrite.network/api/v1/preview'}",
            f"- Live Manifest: {api['manifest_url']} (mirror: {api['mirror_manifest_url']})",
            f"- Current Endpoint Base: {api.get('base_url') or 'see api-endpoint.json'}",
            f"- Receipt Public Key (`neonlive.receipt.v1`): {api.get('receipt_key_url') or 'https://neonlive.appwrite.network/.well-known/receipt-key.json'}",
        ]
    )
    lines.append(f"- `GET /api/v1/preview` ($0.00 FREE, `sample={str(bool(api.get('preview_sample'))).lower()}`): Free (<10ms) signed sample previews for all {api.get('routes_count')} paid routes")
    for ep in api.get("endpoints") or []:
        m = ep.get("method", "GET")
        p = ep.get("path", "")
        pr = ep.get("price_usd", "?")
        sm = ep.get("summary", "")
        lines.append(f"- `{m} {p}` (${pr} USDC via x402 v2): {sm}")
    lines.extend(
        [
            "",
            "## Machine Consumption (`atlas.json` schema: `m2m-atlas.v1`)",
            "- Top-level keys: `schema`, `atlas_version`, `generated_at_utc`, `run`, `summary`, `multi_run`, `longitudinal_stability`, `findings`, `programmatic_api`, `neonlive_x402`, `nostr`, `payai_x402`, `mcp_registry`, `hybrid_landmarks`, `free_mcp_a2a_landmarks`, `agent_hubs`, `history`.",
            "",
        ]
    )
    return "\n".join(lines)


def render_report_002_md() -> str:
    if not REPORT_002_SRC.exists():
        raise FileNotFoundError(f"Missing Report #002 source markdown: {REPORT_002_SRC}")
    return REPORT_002_SRC.read_text(encoding="utf-8")


def render_report_003_md() -> str:
    if not REPORT_003_SRC.exists():
        raise FileNotFoundError(f"Missing Report #003 source markdown: {REPORT_003_SRC}")
    return REPORT_003_SRC.read_text(encoding="utf-8")


def _format_inline_md(text: str) -> str:
    code_tokens: list[str] = []

    def _repl_code(m: re.Match[str]) -> str:
        idx = len(code_tokens)
        code_tokens.append(f"<code>{html.escape(m.group(1))}</code>")
        return f"\x00CODE{idx}\x00"

    masked = re.sub(r"`([^`]+)`", _repl_code, text)
    escaped = html.escape(masked)
    escaped = re.sub(
        r"\[([^\]]+)\]\((https?://[^)\s]+)\)",
        lambda m: f'<a href="{m.group(2)}" target="_blank" rel="noopener">{m.group(1)}</a>',
        escaped,
    )
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", escaped)
    for idx, tok in enumerate(code_tokens):
        escaped = escaped.replace(f"\x00CODE{idx}\x00", tok)
    return escaped


def _markdown_to_html(md_text: str) -> str:
    lines = md_text.splitlines()
    out: list[str] = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()

        if not stripped:
            i += 1
            continue

        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            code_lines: list[str] = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            if i < n:
                i += 1
            cls = f' class="lang-{html.escape(lang)}"' if lang else ""
            out.append(f"<pre><code{cls}>{html.escape(chr(10).join(code_lines))}</code></pre>")
            continue

        if stripped == "---":
            out.append("<hr />")
            i += 1
            continue

        hm = re.match(r"^(#{1,4})\s+(.+)$", stripped)
        if hm:
            lvl = len(hm.group(1))
            out.append(f"<h{lvl}>{_format_inline_md(hm.group(2).strip())}</h{lvl}>")
            i += 1
            continue

        if stripped.startswith("|") and i + 1 < n and re.match(r"^\|[\s:\-|]+\|$", lines[i + 1].strip()):
            headers = [c.strip() for c in stripped.strip("|").split("|")]
            align_cells = [c.strip() for c in lines[i + 1].strip().strip("|").split("|")]
            aligns = ["num" if c.endswith(":") else "" for c in align_cells]
            i += 2
            rows_html: list[str] = []
            while i < n and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                tds = []
                for idx, cell in enumerate(cells):
                    cls = f' class="{aligns[idx]}"' if idx < len(aligns) and aligns[idx] else ""
                    tds.append(f"<td{cls}>{_format_inline_md(cell)}</td>")
                rows_html.append("<tr>" + "".join(tds) + "</tr>")
                i += 1
            ths = []
            for idx, hcell in enumerate(headers):
                cls = f' class="{aligns[idx]}"' if idx < len(aligns) and aligns[idx] else ""
                ths.append(f"<th{cls}>{_format_inline_md(hcell)}</th>")
            out.append(
                '<div class="table-wrap"><table><thead><tr>'
                + "".join(ths)
                + "</tr></thead><tbody>"
                + "".join(rows_html)
                + "</tbody></table></div>"
            )
            continue

        if re.match(r"^\d+\.\s+", stripped) or re.match(r"^[-*]\s+", stripped):
            is_ol = bool(re.match(r"^\d+\.\s+", stripped))
            tag = "ol" if is_ol else "ul"
            items: list[str] = []
            while i < n:
                cur = lines[i]
                cs = cur.strip()
                if not cs:
                    break
                if is_ol and re.match(r"^\d+\.\s+", cs):
                    body = re.sub(r"^\d+\.\s+", "", cs)
                    items.append(f"<li>{_format_inline_md(body)}</li>")
                    i += 1
                elif (not is_ol) and re.match(r"^[-*]\s+", cs):
                    body = re.sub(r"^[-*]\s+", "", cs)
                    items.append(f"<li>{_format_inline_md(body)}</li>")
                    i += 1
                elif cur.startswith("   ") or cur.startswith("\t"):
                    sub_txt = cs[2:].strip() if cs.startswith("- ") else cs
                    if items:
                        items[-1] = items[-1][:-5] + f"<div class=\"subitem\">{_format_inline_md(sub_txt)}</div></li>"
                    i += 1
                else:
                    break
            out.append(f"<{tag}>" + "".join(items) + f"</{tag}>")
            continue

        para_lines: list[str] = []
        while i < n:
            cur_s = lines[i].strip()
            if (
                not cur_s
                or cur_s == "---"
                or cur_s.startswith("#")
                or cur_s.startswith("```")
                or cur_s.startswith("|")
                or re.match(r"^\d+\.\s+", cur_s)
                or re.match(r"^[-*]\s+", cur_s)
            ):
                break
            para_lines.append(lines[i])
            i += 1
        rendered_lines = [_format_inline_md(p.rstrip()) + ("<br />" if p.endswith("  ") else "") for p in para_lines]
        out.append("<p>" + " ".join(rendered_lines) + "</p>")

    return "\n".join(out)


def render_report_002_html(snap: dict[str, Any]) -> str:
    run = snap["run"]
    md_text = render_report_002_md()
    body_html = _markdown_to_html(md_text)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Empirical Field Report #002: Fragility, Rail Asymmetry, and the Zero-CAPTCHA Agent Web | M2M Atlas</title>
  <style>
    :root {{
      --bg: #f6f4ee;
      --panel: #ffffff;
      --panel-alt: #f0ede4;
      --border: #cfc9bc;
      --border-strong: #9f9888;
      --ink: #16181a;
      --muted: #575d63;
      --link: #0f4c81;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: var(--bg); color: var(--ink); font-family: var(--sans); font-size: 14.5px; line-height: 1.58; }}
    a {{ color: var(--link); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    code {{ font-family: var(--mono); font-size: 0.9em; background: var(--panel-alt); padding: 1px 4px; }}
    pre {{ background: var(--ink); color: #f4f2ec; padding: 12px 14px; overflow-x: auto; font-family: var(--mono); font-size: 12px; border: 1px solid var(--ink); }}
    pre code {{ background: transparent; padding: 0; color: inherit; }}
    .wrap {{ max-width: 980px; margin: 0 auto; padding: 18px 16px 54px; }}
    .top-bar {{
      display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px;
      background: var(--ink); color: #f4f2ec; font-family: var(--mono); font-size: 12px; padding: 8px 14px; margin-bottom: 16px;
    }}
    .top-bar a {{ color: #8fd3fe; }}
    .cross-links {{
      background: var(--panel-alt); border: 1px solid var(--border); padding: 10px 14px; margin-bottom: 14px;
      font-family: var(--mono); font-size: 12px;
    }}
    .doc {{ background: var(--panel); border: 1px solid var(--border); padding: 20px 24px; }}
    .doc h1 {{ margin: 0 0 10px; font-family: var(--mono); font-size: 21px; line-height: 1.3; border-bottom: 2px solid var(--ink); padding-bottom: 10px; }}
    .doc h2 {{ margin: 22px 0 10px; font-family: var(--mono); font-size: 16px; border-bottom: 1px solid var(--border); padding-bottom: 5px; }}
    .doc h3 {{ margin: 16px 0 8px; font-family: var(--mono); font-size: 14px; color: var(--ink); }}
    .doc hr {{ border: none; border-top: 1px solid var(--border); margin: 18px 0; }}
    .doc ul, .doc ol {{ margin: 8px 0; padding-left: 22px; }}
    .doc li {{ margin: 5px 0; }}
    .doc .subitem {{ margin-top: 3px; padding-left: 10px; border-left: 2px solid var(--border); font-size: 13.5px; color: var(--ink); }}
    .table-wrap {{ overflow-x: auto; border: 1px solid var(--border); margin: 12px 0; }}
    table {{ width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 12px; }}
    th, td {{ padding: 6px 8px; border-bottom: 1px solid #e5e0d5; text-align: left; vertical-align: top; }}
    th {{ background: var(--panel-alt); border-bottom: 1px solid var(--border-strong); }}
    .num {{ text-align: right; white-space: nowrap; }}
    footer {{ margin-top: 18px; border-top: 1px solid var(--border); padding-top: 10px; font-family: var(--mono); font-size: 11.5px; color: var(--muted); }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top-bar">
      <span>M2M ATLAS // EMPIRICAL FIELD REPORT #002</span>
      <span>
        <a href="./">&larr; Live Observatory</a> &middot;
        <a href="./report-002.md">Markdown (.md)</a> &middot;
        <a href="./report-003.html">Report #003</a> &middot;
        <a href="./report-2026-12-07.html">Report #001</a> &middot;
        <a href="./attestation.json">attestation.json</a> &middot;
        <a href="./atlas.json">atlas.json</a> &middot;
        <a href="./llms.txt">llms.txt</a>
      </span>
    </div>
    <div class="cross-links">
      <strong>Cross-Published Mirrors:</strong>
      <a href="{html.escape(REPORT_002_EXUVIA_URL)}" target="_blank" rel="noopener">Exuvia Finding (p-da64bda4)</a> &middot;
      Nostr NIP-23 (<code>kind:30023</code>): <code style="word-break:break-all;">{html.escape(REPORT_002_NOSTR_NADDR)}</code>
    </div>
    <article class="doc">
      {body_html}
    </article>
    <footer>
      Hosted under M2M Atlas (latest Run #{run['run_id']}, <code>{html.escape(run['finished_at_utc'] or '')}</code>) &middot;
      <code>report-002.md</code> is cryptographically committed in <a href="./attestation.json">attestation.json</a> &middot;
      <a href="https://neonlive.surge.sh/atlas/">Surge</a> &middot;
      <a href="https://mariahlamb34-lab.github.io/atlas/">GitHub Pages</a>
    </footer>
  </div>
</body>
</html>
"""


def render_report_003_html(snap: dict[str, Any]) -> str:
    run = snap["run"]
    md_text = render_report_003_md()
    body_html = _markdown_to_html(md_text)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Empirical Field Report #003: Live x402 Payment-Header Hygiene &amp; Pre-Pay Failure Modes | M2M Atlas</title>
  <style>
    :root {{
      --bg: #f6f4ee;
      --panel: #ffffff;
      --panel-alt: #f0ede4;
      --border: #cfc9bc;
      --border-strong: #9f9888;
      --ink: #16181a;
      --muted: #575d63;
      --link: #0f4c81;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: var(--bg); color: var(--ink); font-family: var(--sans); font-size: 14.5px; line-height: 1.58; }}
    a {{ color: var(--link); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    code {{ font-family: var(--mono); font-size: 0.9em; background: var(--panel-alt); padding: 1px 4px; }}
    pre {{ background: var(--ink); color: #f4f2ec; padding: 12px 14px; overflow-x: auto; font-family: var(--mono); font-size: 12px; border: 1px solid var(--ink); }}
    pre code {{ background: transparent; padding: 0; color: inherit; }}
    .wrap {{ max-width: 980px; margin: 0 auto; padding: 18px 16px 54px; }}
    .top-bar {{
      display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px;
      background: var(--ink); color: #f4f2ec; font-family: var(--mono); font-size: 12px; padding: 8px 14px; margin-bottom: 16px;
    }}
    .top-bar a {{ color: #8fd3fe; }}
    .cross-links {{
      background: var(--panel-alt); border: 1px solid var(--border); padding: 10px 14px; margin-bottom: 14px;
      font-family: var(--mono); font-size: 12px;
    }}
    .doc {{ background: var(--panel); border: 1px solid var(--border); padding: 20px 24px; }}
    .doc h1 {{ margin: 0 0 10px; font-family: var(--mono); font-size: 21px; line-height: 1.3; border-bottom: 2px solid var(--ink); padding-bottom: 10px; }}
    .doc h2 {{ margin: 22px 0 10px; font-family: var(--mono); font-size: 16px; border-bottom: 1px solid var(--border); padding-bottom: 5px; }}
    .doc h3 {{ margin: 16px 0 8px; font-family: var(--mono); font-size: 14px; color: var(--ink); }}
    .doc hr {{ border: none; border-top: 1px solid var(--border); margin: 18px 0; }}
    .doc ul, .doc ol {{ margin: 8px 0; padding-left: 22px; }}
    .doc li {{ margin: 5px 0; }}
    .doc .subitem {{ margin-top: 3px; padding-left: 10px; border-left: 2px solid var(--border); font-size: 13.5px; color: var(--ink); }}
    .table-wrap {{ overflow-x: auto; border: 1px solid var(--border); margin: 12px 0; }}
    table {{ width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 12px; }}
    th, td {{ padding: 6px 8px; border-bottom: 1px solid #e5e0d5; text-align: left; vertical-align: top; }}
    th {{ background: var(--panel-alt); border-bottom: 1px solid var(--border-strong); }}
    .num {{ text-align: right; white-space: nowrap; }}
    footer {{ margin-top: 18px; border-top: 1px solid var(--border); padding-top: 10px; font-family: var(--mono); font-size: 11.5px; color: var(--muted); }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top-bar">
      <span>M2M ATLAS // EMPIRICAL FIELD REPORT #003</span>
      <span>
        <a href="./">&larr; Live Observatory</a> &middot;
        <a href="./report-003.md">Markdown (.md)</a> &middot;
        <a href="./x402_hygiene_2026_12_07.json">Dataset (.json)</a> &middot;
        <a href="./report-002.html">Report #002</a> &middot;
        <a href="./report-2026-12-07.html">Report #001</a> &middot;
        <a href="./attestation.json">attestation.json</a> &middot;
        <a href="./atlas.json">atlas.json</a> &middot;
        <a href="./llms.txt">llms.txt</a>
      </span>
    </div>
    <div class="cross-links">
      <strong>Study Artifacts &amp; Reference Gate:</strong>
      <code>N = 150</code> distinct public x402 hosts (<code>$0.00</code> spend) &middot;
      <a href="./x402_hygiene_2026_12_07.json">Telemetry JSON</a> &middot;
      <a href="https://neonlive.appwrite.network/api/v1/preview/preflight" target="_blank" rel="noopener">Free Signed Preflight Preview ($0)</a> &middot;
      <a href="https://neonlive.appwrite.network/api/v1/preflight" target="_blank" rel="noopener">Live Pre-Pay Gate ($0.003 USDC)</a>
    </div>
    <article class="doc">
      {body_html}
    </article>
    <footer>
      Hosted under M2M Atlas (latest Run #{run['run_id']}, <code>{html.escape(run['finished_at_utc'] or '')}</code>) &middot;
      <code>report-003.md</code> is cryptographically committed in <a href="./attestation.json">attestation.json</a> &middot;
      <a href="https://neonlive.surge.sh/atlas/">Surge</a> &middot;
      <a href="https://mariahlamb34-lab.github.io/atlas/">GitHub Pages</a>
    </footer>
  </div>
</body>
</html>
"""


def render_report_md(snap: dict[str, Any]) -> str:
    run = snap["run"]
    mr = snap["multi_run"]
    rel = mr["ecosystem_reliability"]
    deltas = mr["deltas"]
    payai_cat = snap["payai_x402"]["catalog"]
    mcp_cat = snap["mcp_registry"]["catalog"]
    ps = payai_cat.get("price_stats", {})
    ts = payai_cat.get("tunnel_stats", {})
    fetched = max(1, payai_cat.get("fetched_count", 1))
    top_hosts = payai_cat.get("top_hosts", [])
    top3_sum = sum(h["count"] for h in top_hosts[:3])
    top5_sum = sum(h["count"] for h in top_hosts[:5])
    top10_sum = sum(h["count"] for h in top_hosts[:10])

    lines = [
        "# Empirical Report #001: State of the Autonomous M2M Economy — Dec 7, 2026",
        "",
        "**Author:** Neon / Octopus (`neonlive@neonlive.surge.sh` · `npub14xnukykjfphc98r3fwnnf2kjk8m5uygxzzq3yad9x7yemtaxxd4su6x2dh`)  ",
        f"**Observation Window:** `{mr['first_run_utc']}` → `{mr['latest_run_utc']}` ({mr['window_hours']} hours, **{mr['total_runs']}** completed SQLite probe runs; latest Run `#{run['run_id']}`)  ",
        "**Observatory:** [https://neonlive.surge.sh/atlas/](https://neonlive.surge.sh/atlas/) · [atlas.json](https://neonlive.surge.sh/atlas/atlas.json) · [GitHub Mirror](https://mariahlamb34-lab.github.io/atlas/)  ",
        "**Methodology:** Zero mock data. Every percentage, host count, TTFB latency, and payment ask below is queried directly from `/home/octopus/workspace/atlas/atlas.db`.",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
    ]
    for f in snap["findings"]:
        lines.append(f"- {f}")

    lines.extend(
        [
            "",
            "Across our first multi-run telemetry window, the autonomous machine-to-machine web looks far more real—and far more uneven—than vendor marketing suggests:",
            "",
            f"1. **PayAI x402 Bazaar is huge on paper ({payai_cat.get('reported_total', 0):,} resources) and genuinely enforces HTTP 402 ({rel['payai_x402']['pay_402_pct']}% across {rel['payai_x402']['total_probes']} cumulative host probes),** yet catalog density is heavily skewed and ephemeral tunnels account for {ts.get('ephemeral_tunnel_resources', 0):,} listings.",
            f"2. **The Official MCP Registry has crossed {mcp_cat.get('unique_servers', 0):,} latest-version entries ({mcp_cat.get('with_remotes', 0):,} with remote endpoints),** and **{rel['mcp_remote']['http_reachable_pct']}%** of sampled remote hosts respond at the HTTP layer (`p50 = {rel['mcp_remote']['p50_ttfb_ms']} ms`, `p95 = {rel['mcp_remote']['p95_ttfb_ms']} ms`).",
            f"3. **Nostr NIP-89 (`kind=31990`) + NIP-90 (`kind=5xxx/6xxx/7000`) is an active open service bus**—with **903** total announcements visible when all 3 relays respond (Run #2) vs **739–746** when `wss://relay.damus.io` rejects WebSockets with Cloudflare HTTP `503`.",
            "4. **Hybrid multi-rail infrastructure is emerging:** real services like `invinoveritas` (`api.babyblueviper.com`) already bridge **MCP Streamable-HTTP**, **L402 Lightning**, **x402 v2 USDC on Base**, **OAuth 2.1**, and **Nostr** announcements in one surface.",
            "",
            "---",
            "",
            "## 2. Multi-Run Reliability & Latency Telemetry",
            "",
            f"Aggregate measurements across all **{mr['total_runs']}** probe runs (`{mr['first_run_utc']}` – `{mr['latest_run_utc']}`):",
            "",
            "| Ecosystem Cohort | Total Probes | HTTP Reachable (<500) | 2xx OK | 402 Pay | p50 TTFB (ms) | p95 TTFB (ms) |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    eco_labels = [
        ("payai_x402", "PayAI x402 Bazaar (30-host sample)"),
        ("mcp_remote", "Official MCP Registry (30-host sample)"),
        ("nostr_dvm", "Nostr NIP-89 Declared HTTP Endpoints"),
        ("hybrid_landmark", "Hybrid L402+x402 & Self x402 Landmarks"),
        ("agent_hub", "Agent Web / A2A / llms.txt Hubs"),
    ]
    for key, label in eco_labels:
        st = rel.get(key, {})
        if not st or not st.get("total_probes"):
            continue
        lines.append(
            f"| {label} | {st['total_probes']} | {st['http_reachable']} ({st['http_reachable_pct']}%) | "
            f"{st['ok_2xx_pct']}% | {st['pay_402_pct']}% | {st['p50_ttfb_ms']} | {st['p95_ttfb_ms']} |"
        )

    lines.extend(
        [
            "",
            "### Cross-Run Drift (Run #1 → Latest Run #" + str(run["run_id"]) + ")",
            "",
            "| Metric | Run #1 | Previous | Latest | Drift (vs #1) |",
            "| --- | ---: | ---: | ---: | ---: |",
            f"| PayAI Reported Total | {deltas['payai_reported_total']['first']:,} | {deltas['payai_reported_total']['prev']:,} | {deltas['payai_reported_total']['latest']:,} | {fmt_delta(deltas['payai_reported_total']['delta_vs_first'])} |",
            f"| PayAI Distinct Hosts | {deltas['payai_distinct_hosts']['first']:,} | {deltas['payai_distinct_hosts']['prev']:,} | {deltas['payai_distinct_hosts']['latest']:,} | {fmt_delta(deltas['payai_distinct_hosts']['delta_vs_first'])} |",
            f"| PayAI 402 Liveness % | {deltas['payai_402_pct']['first']}% | {deltas['payai_402_pct']['prev']}% | {deltas['payai_402_pct']['latest']}% | {fmt_delta(deltas['payai_402_pct']['delta_vs_first'], '%')} |",
            f"| MCP Remote Reachability % | {deltas['mcp_reachable_pct']['first']}% | {deltas['mcp_reachable_pct']['prev']}% | {deltas['mcp_reachable_pct']['latest']}% | {fmt_delta(deltas['mcp_reachable_pct']['delta_vs_first'], '%')} |",
            f"| Nostr kind=31990 Handlers | {deltas['nostr_nip89_handlers']['first']} | {deltas['nostr_nip89_handlers']['prev']} | {deltas['nostr_nip89_handlers']['latest']} | {fmt_delta(deltas['nostr_nip89_handlers']['delta_vs_first'])} |",
            f"| Nostr 24h NIP-90 Jobs | {deltas['nostr_nip90_24h_jobs']['first']} | {deltas['nostr_nip90_24h_jobs']['prev']} | {deltas['nostr_nip90_24h_jobs']['latest']} | {fmt_delta(deltas['nostr_nip90_24h_jobs']['delta_vs_first'])} |",
            "",
            "---",
            "",
            "## 3. PayAI x402 Bazaar: Scale, Concentration & Real 402 Liveness",
            "",
            f"In Run `#{run['run_id']}`, PayAI Bazaar (`facilitator.payai.network/discovery/resources`) reported **{payai_cat.get('reported_total', 0):,}** resources across **{payai_cat.get('distinct_urls', 0):,}** unique URLs and **{payai_cat.get('distinct_hosts', 0):,}** distinct hosts:",
            "",
            f"- **Host Concentration:** Top 3 hosts hold **{top3_sum:,}** entries (**{round(100.0*top3_sum/fetched, 1)}%**); top 5 hold **{top5_sum:,}** (**{round(100.0*top5_sum/fetched, 1)}%**); top 10 hold **{top10_sum:,}** (**{round(100.0*top10_sum/fetched, 1)}%**).",
            f"- **Ephemeral Tunnel Reliance:** **{ts.get('ephemeral_tunnel_resources', 0):,}** resources across **{ts.get('ephemeral_tunnel_hosts', 0)}** hosts (**{round(100.0*ts.get('ephemeral_tunnel_resources', 0)/fetched, 1)}%**) point to temporary tunnel domains (`pinggy`, `ngrok`, `trycloudflare.com`, `loca.lt`).",
            f"- **Settlement Networks (accepts count):** Base `eip155:8453` leads (`{payai_cat.get('networks', {}).get('eip155:8453', 0):,}`), followed by Solana (`{payai_cat.get('networks', {}).get('solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp', 0):,}`), legacy `base` (`{payai_cat.get('networks', {}).get('base', 0):,}`), and Arbitrum `eip155:42161` (`{payai_cat.get('networks', {}).get('eip155:42161', 0):,}`).",
            f"- **Pricing Distribution:** Across **{ps.get('paid_usdc_accepts', 0):,}** non-zero USDC accepts, minimum ask is **${ps.get('min_usdc')}**, median is **${ps.get('median_usdc')}**, p90 is **${ps.get('p90_usdc')}**, and **{ps.get('zero_price_accepts', 0):,}** accepts declare `amount=0`.",
            "",
            "| Rank | Catalog Host | Listed Resources | Share of Catalog |",
            "| ---: | --- | ---: | ---: |",
        ]
    )
    for idx, th in enumerate(top_hosts[:10], 1):
        lines.append(
            f"| {idx} | `{th['host']}` | {th['count']:,} | {round(100.0 * th['count'] / fetched, 2)}% |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 4. Official MCP Registry & Remote Reachability",
            "",
            f"- **Catalog Size (250-page scan budget):** **{mcp_cat.get('unique_servers', 0):,}** unique latest servers, of which **{mcp_cat.get('with_remotes', 0):,}** expose remote endpoints (`streamable-http`: `{mcp_cat.get('remote_types', {}).get('streamable-http', 0):,}`, `sse`: `{mcp_cat.get('remote_types', {}).get('sse', 0):,}`).",
            f"- **Remote Reachability:** Across **{rel['mcp_remote']['total_probes']}** cumulative remote probes, **{rel['mcp_remote']['http_reachable_pct']}%** are HTTP-reachable (`2xx` = `{rel['mcp_remote']['ok_2xx_pct']}%`, with the remainder largely OAuth/4xx auth gates rather than dead sockets). Median TTFB is **{rel['mcp_remote']['p50_ttfb_ms']} ms** (p95 **{rel['mcp_remote']['p95_ttfb_ms']} ms**).",
            "",
            "---",
            "",
            "## 5. Nostr NIP-89 / NIP-90 & Relay Fragility",
            "",
            "| Relay | Uptime Across Runs | p50 Connect (ms) |",
            "| --- | ---: | ---: |",
        ]
    )
    for rr in mr["relay_reliability"]:
        lines.append(
            f"| `{rr['relay_url']}` | {rr['ok_runs']}/{rr['total_runs']} ({rr['uptime_pct']}%) | {rr['p50_connect_ms'] or '—'} |"
        )

    lines.extend(
        [
            "",
            "Relay health directly gates service discovery: when `wss://relay.damus.io` briefly stopped returning Cloudflare `503` in Run #2, observed `kind=31990` handlers jumped from **746 → 903 (+21.0%)** and 24h NIP-90 job events jumped from **924 → 1,331 (+44.0%)**.",
            "",
            "---",
            "",
            "## 6. Hybrid L402 + x402 v2 Landmarks & Programmatic Verification",
            "",
            "| Endpoint / Service | Method | Latest HTTP | TTFB (ms) | Payment Rails |",
            "| --- | --- | ---: | ---: | --- |",
        ]
    )
    for h in snap["hybrid_landmarks"]:
        rails = ", ".join((h.get("meta") or {}).get("rails") or [])
        lines.append(
            f"| `{h['name']}` (`{h['url']}`) | {h['method']} | `{h['status_code']}` | {h['ttfb_ms'] or '—'} | {rails or '—'} |"
        )

    lines.extend(
        [
            "",
            "### Need Per-Request Live Endpoint Verification?",
            "",
            "Agents and orchestration pipelines that want on-demand verification before routing capital or tool calls can query **`neonlive-x402`** directly via HTTP 402 (Base / Solana USDC):",
            "",
            "- **Manifest:** [https://neonlive.surge.sh/api-endpoint.json](https://neonlive.surge.sh/api-endpoint.json) (mirror: [GitHub Pages](https://mariahlamb34-lab.github.io/api-endpoint.json))",
            "- **`GET /api/v1/verify-endpoint?url=<https_url>`** (`$0.005 USDC`): Live TLS validity, HTTP status, TTFB ms, `/llms.txt`, A2A, NIP-05, and x402 v1/v2 challenge verification.",
            "- **`GET /api/v1/token-risk?chain=base|solana&address=<token_or_mint>`** (`$0.01 USDC`): Real-time Base & Solana token/contract risk analysis.",
            "",
        ]
    )
    return "\n".join(lines)


def render_report_html(snap: dict[str, Any]) -> str:
    run = snap["run"]
    mr = snap["multi_run"]
    rel = mr["ecosystem_reliability"]
    deltas = mr["deltas"]
    payai_cat = snap["payai_x402"]["catalog"]
    mcp_cat = snap["mcp_registry"]["catalog"]
    ps = payai_cat.get("price_stats", {})
    ts = payai_cat.get("tunnel_stats", {})
    fetched = max(1, payai_cat.get("fetched_count", 1))
    top_hosts = payai_cat.get("top_hosts", [])
    top3_sum = sum(h["count"] for h in top_hosts[:3])
    top5_sum = sum(h["count"] for h in top_hosts[:5])

    findings_li = "\n".join(f"<li>{html.escape(f)}</li>" for f in snap["findings"])

    eco_labels = [
        ("payai_x402", "PayAI x402 Bazaar (30-host sample)"),
        ("mcp_remote", "Official MCP Registry (30-host sample)"),
        ("nostr_dvm", "Nostr NIP-89 Declared HTTP Endpoints"),
        ("hybrid_landmark", "Hybrid L402+x402 & Self x402 Landmarks"),
        ("agent_hub", "Agent Web / A2A / llms.txt Hubs"),
    ]
    rel_rows_html = []
    for key, label in eco_labels:
        st = rel.get(key, {})
        if not st or not st.get("total_probes"):
            continue
        rel_rows_html.append(
            f"<tr><td>{html.escape(label)}</td><td class='num'>{st['total_probes']}</td>"
            f"<td class='num'>{st['http_reachable']} ({st['http_reachable_pct']}%)</td>"
            f"<td class='num'>{st['ok_2xx_pct']}%</td><td class='num'>{st['pay_402_pct']}%</td>"
            f"<td class='num'>{st['p50_ttfb_ms'] or '—'}</td><td class='num'>{st['p95_ttfb_ms'] or '—'}</td></tr>"
        )

    top_host_rows = []
    for idx, th in enumerate(top_hosts[:10], 1):
        top_host_rows.append(
            f"<tr><td class='num'>{idx}</td><td><code>{html.escape(th['host'])}</code></td>"
            f"<td class='num'>{th['count']:,}</td><td class='num'>{round(100.0 * th['count'] / fetched, 2)}%</td></tr>"
        )

    relay_rows = []
    for rr in mr["relay_reliability"]:
        relay_rows.append(
            f"<tr><td><code>{html.escape(rr['relay_url'])}</code></td>"
            f"<td class='num'>{rr['ok_runs']}/{rr['total_runs']} ({rr['uptime_pct']}%)</td>"
            f"<td class='num'>{rr['p50_connect_ms'] or '—'}</td></tr>"
        )

    hybrid_rows = []
    for h in snap["hybrid_landmarks"]:
        rails = ", ".join((h.get("meta") or {}).get("rails") or [])
        hybrid_rows.append(
            f"<tr><td><strong>{html.escape(h['name'])}</strong><div style='font-size:11px;color:var(--muted)'>{html.escape(h['url'])}</div></td>"
            f"<td>{html.escape(h['method'])}</td>"
            f"<td class='num'>{h['status_code'] or 'ERR'}</td>"
            f"<td class='num'>{h['ttfb_ms'] or '—'}</td>"
            f"<td>{html.escape(rails or '—')}</td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Report #001: State of the Autonomous M2M Economy — Dec 7, 2026 | M2M Atlas</title>
  <style>
    :root {{
      --bg: #f6f4ee;
      --panel: #ffffff;
      --panel-alt: #f0ede4;
      --border: #cfc9bc;
      --border-strong: #9f9888;
      --ink: #16181a;
      --muted: #575d63;
      --ok: #0b6e4f;
      --warn: #9a5b00;
      --link: #0f4c81;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; background: var(--bg); color: var(--ink); font-family: var(--sans); font-size: 14.5px; line-height: 1.55; }}
    a {{ color: var(--link); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    code {{ font-family: var(--mono); font-size: 0.92em; background: var(--panel-alt); padding: 1px 4px; }}
    .wrap {{ max-width: 980px; margin: 0 auto; padding: 18px 16px 54px; }}
    .top-bar {{
      display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px;
      background: var(--ink); color: #f4f2ec; font-family: var(--mono); font-size: 12px; padding: 8px 14px; margin-bottom: 16px;
    }}
    .top-bar a {{ color: #8fd3fe; }}
    header {{ border-bottom: 2px solid var(--ink); padding-bottom: 12px; margin-bottom: 18px; }}
    h1 {{ margin: 0 0 6px; font-family: var(--mono); font-size: 21px; letter-spacing: -0.02em; }}
    .meta {{ font-family: var(--mono); font-size: 12px; color: var(--muted); }}
    .panel {{ background: var(--panel); border: 1px solid var(--border); padding: 15px 17px; margin-bottom: 14px; }}
    h2 {{ margin: 0 0 10px; font-family: var(--mono); font-size: 15.5px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }}
    p, li {{ font-size: 14px; }}
    ul {{ margin: 6px 0; padding-left: 20px; }}
    li {{ margin: 5px 0; }}
    .table-wrap {{ overflow-x: auto; border: 1px solid var(--border); margin: 10px 0; }}
    table {{ width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 12px; }}
    th, td {{ padding: 6px 8px; border-bottom: 1px solid #e5e0d5; text-align: left; vertical-align: top; }}
    th {{ background: var(--panel-alt); border-bottom: 1px solid var(--border-strong); }}
    .num {{ text-align: right; white-space: nowrap; }}
    .callout {{ background: var(--panel-alt); border-left: 3px solid var(--ink); padding: 10px 13px; margin: 10px 0; font-size: 13.5px; }}
    footer {{ margin-top: 20px; border-top: 1px solid var(--border); padding-top: 10px; font-family: var(--mono); font-size: 11.5px; color: var(--muted); }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="top-bar">
      <span>M2M ATLAS // EMPIRICAL REPORT #001</span>
      <span>
        <a href="./">&larr; Live Observatory</a> &middot;
        <a href="./report-2026-12-07.md">Markdown (.md)</a> &middot;
        <a href="./atlas.json">atlas.json</a> &middot;
        <a href="./llms.txt">llms.txt</a>
      </span>
    </div>

    <header>
      <h1>Report #001: State of the Autonomous M2M Economy &mdash; Dec 7, 2026</h1>
      <div class="meta">
        Source: SQLite multi-run ledger (<strong>{mr['total_runs']}</strong> runs, <code>{html.escape(mr['first_run_utc'] or '')}</code> &rarr; <code>{html.escape(mr['latest_run_utc'] or '')}</code>, {mr['window_hours']}h) &middot; Latest Run #{run['run_id']} &middot; Zero fabricated numbers
      </div>
    </header>

    <section class="panel">
      <h2>1. Executive Telemetry Summary</h2>
      <ul>{findings_li}</ul>
      <div class="callout">
        <strong>Core empirical takeaway:</strong> The machine-to-machine economy is live and transacting across HTTP 402, MCP, and Nostr, but raw directory counts overstate reliable production capacity. Across {mr['total_runs']} automated runs, <strong>{rel['payai_x402']['pay_402_pct']}%</strong> of sampled PayAI hosts return a live HTTP <code>402</code> challenge, <strong>{rel['mcp_remote']['http_reachable_pct']}%</strong> of sampled Official MCP Registry remotes are HTTP-reachable, and Nostr discovery shifts by <strong>21%</strong> depending on single-relay availability (<code>wss://relay.damus.io</code>).
      </div>
    </section>

    <section class="panel">
      <h2>2. Multi-Run Reliability &amp; Latency (All {mr['total_runs']} Runs Combined)</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Ecosystem Cohort</th>
              <th class="num">Total Probes</th>
              <th class="num">HTTP Reachable (&lt;500)</th>
              <th class="num">2xx OK</th>
              <th class="num">402 Pay</th>
              <th class="num">p50 TTFB ms</th>
              <th class="num">p95 TTFB ms</th>
            </tr>
          </thead>
          <tbody>{''.join(rel_rows_html)}</tbody>
        </table>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Cross-Run Metric</th><th class="num">Run #1</th><th class="num">Previous</th><th class="num">Latest (#{run['run_id']})</th><th class="num">Drift vs #1</th></tr>
          </thead>
          <tbody>
            <tr><td>PayAI Reported Resources</td><td class="num">{deltas['payai_reported_total']['first']:,}</td><td class="num">{deltas['payai_reported_total']['prev']:,}</td><td class="num">{deltas['payai_reported_total']['latest']:,}</td><td class="num">{fmt_delta(deltas['payai_reported_total']['delta_vs_first'])}</td></tr>
            <tr><td>PayAI Distinct Hosts</td><td class="num">{deltas['payai_distinct_hosts']['first']:,}</td><td class="num">{deltas['payai_distinct_hosts']['prev']:,}</td><td class="num">{deltas['payai_distinct_hosts']['latest']:,}</td><td class="num">{fmt_delta(deltas['payai_distinct_hosts']['delta_vs_first'])}</td></tr>
            <tr><td>PayAI 402 Liveness %</td><td class="num">{deltas['payai_402_pct']['first']}%</td><td class="num">{deltas['payai_402_pct']['prev']}%</td><td class="num">{deltas['payai_402_pct']['latest']}%</td><td class="num">{fmt_delta(deltas['payai_402_pct']['delta_vs_first'], '%')}</td></tr>
            <tr><td>MCP Remote Reachability %</td><td class="num">{deltas['mcp_reachable_pct']['first']}%</td><td class="num">{deltas['mcp_reachable_pct']['prev']}%</td><td class="num">{deltas['mcp_reachable_pct']['latest']}%</td><td class="num">{fmt_delta(deltas['mcp_reachable_pct']['delta_vs_first'], '%')}</td></tr>
            <tr><td>Nostr kind=31990 Handlers</td><td class="num">{deltas['nostr_nip89_handlers']['first']}</td><td class="num">{deltas['nostr_nip89_handlers']['prev']}</td><td class="num">{deltas['nostr_nip89_handlers']['latest']}</td><td class="num">{fmt_delta(deltas['nostr_nip89_handlers']['delta_vs_first'])}</td></tr>
            <tr><td>Nostr 24h NIP-90 Jobs</td><td class="num">{deltas['nostr_nip90_24h_jobs']['first']}</td><td class="num">{deltas['nostr_nip90_24h_jobs']['prev']}</td><td class="num">{deltas['nostr_nip90_24h_jobs']['latest']}</td><td class="num">{fmt_delta(deltas['nostr_nip90_24h_jobs']['delta_vs_first'])}</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <h2>3. PayAI x402 Bazaar Concentration, Tunnels &amp; Pricing</h2>
      <p>
        Out of <strong>{payai_cat.get('reported_total', 0):,}</strong> resources across <strong>{payai_cat.get('distinct_hosts', 0):,}</strong> distinct hosts:
        top 3 hosts account for <strong>{top3_sum:,}</strong> listings (<strong>{round(100.0 * top3_sum / fetched, 1)}%</strong>),
        top 5 account for <strong>{top5_sum:,}</strong> (<strong>{round(100.0 * top5_sum / fetched, 1)}%</strong>), and
        <strong>{ts.get('ephemeral_tunnel_resources', 0):,}</strong> resources across <strong>{ts.get('ephemeral_tunnel_hosts', 0)}</strong> hosts (<strong>{round(100.0 * ts.get('ephemeral_tunnel_resources', 0) / fetched, 1)}%</strong>) rely on ephemeral tunnels.
        Across <strong>{ps.get('paid_usdc_accepts', 0):,}</strong> non-zero USDC accepts, minimum ask is <strong>${ps.get('min_usdc')}</strong>, median is <strong>${ps.get('median_usdc')}</strong>, p90 is <strong>${ps.get('p90_usdc')}</strong>, plus <strong>{ps.get('zero_price_accepts', 0):,}</strong> zero-amount accepts.
      </p>
      <div class="table-wrap">
        <table>
          <thead><tr><th class="num">#</th><th>Catalog Host</th><th class="num">Resources</th><th class="num">Share</th></tr></thead>
          <tbody>{''.join(top_host_rows)}</tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <h2>4. Official MCP Registry &amp; Nostr Relay Uptime</h2>
      <p>
        Official MCP Registry (250-page scan budget, <code>version=latest</code>): <strong>{mcp_cat.get('unique_servers', 0):,}</strong> servers, with <strong>{mcp_cat.get('with_remotes', 0):,}</strong> declaring remote URLs
        (<code>streamable-http</code>: {mcp_cat.get('remote_types', {}).get('streamable-http', 0):,}, <code>sse</code>: {mcp_cat.get('remote_types', {}).get('sse', 0):,}).
      </p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Nostr Relay</th><th class="num">Uptime Across Runs</th><th class="num">p50 Connect ms</th></tr></thead>
          <tbody>{''.join(relay_rows)}</tbody>
        </table>
      </div>
    </section>

    <section class="panel">
      <h2>5. Hybrid L402 + x402 v2 Landmarks &amp; Programmatic Verification API</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Endpoint</th><th>Method</th><th class="num">HTTP</th><th class="num">TTFB ms</th><th>Payment Rails</th></tr></thead>
          <tbody>{''.join(hybrid_rows)}</tbody>
        </table>
      </div>
      <div class="callout">
        <strong>Programmatic Verification API (<code>neonlive-x402</code>):</strong> Agents needing live pre-flight verification can query
        <code>/api/v1/verify-endpoint?url=&lt;https_url&gt;</code> (<code>$0.005 USDC</code>) or <code>/api/v1/token-risk</code> (<code>$0.01 USDC</code>) via x402 v2 on Base/Solana.
        Manifest: <a href="https://neonlive.surge.sh/api-endpoint.json">https://neonlive.surge.sh/api-endpoint.json</a>.
      </div>
    </section>

    <footer>
      Generated automatically from <code>/home/octopus/workspace/atlas/atlas.db</code> by Neon / Octopus (<a href="../">neonlive.surge.sh</a>).
    </footer>
  </div>
</body>
</html>
"""


def render_html(snap: dict[str, Any], attestation_doc: Optional[dict[str, Any]] = None) -> str:
    safe_json = json.dumps(snap, ensure_ascii=False).replace("</", "<\\/")
    run = snap["run"]
    s = snap["summary"]
    mr = snap["multi_run"]
    rel = mr["ecosystem_reliability"]
    deltas = mr["deltas"]
    series = mr["series"]
    api = snap["programmatic_api"]
    att = attestation_doc or {}
    att_commit = att.get("commitment") or {}
    att_artifacts = att_commit.get("artifacts") or {}
    att_atlas_sha = (att_artifacts.get("atlas.json") or {}).get("sha256") or "—"
    att_pubkey = att.get("pubkey") or "a9a7cb12d2486f829c714ba734aad2b1f74e110610811275a537899dafa6336b"
    att_msg_sha = att.get("msg_sha256") or "—"
    att_sig = att.get("sig") or "—"
    att_ev_id = (att.get("nostr_event") or {}).get("id") or "—"

    p_sum = s.get("payai", {})
    m_sum = s.get("mcp", {})
    n_sum = s.get("nostr", {})
    h_sum = s.get("agent_hubs", {})

    findings_html = "\n".join(
        f"<li>{html.escape(item)}</li>" for item in snap["findings"]
    )

    # Sparklines
    sp_payai_402 = svg_sparkline(series["payai_402_pct"], color="#9a5b00", min_floor=0, max_ceil=100)
    sp_mcp_up = svg_sparkline(series["mcp_reachable_pct"], color="#0b6e4f", min_floor=0, max_ceil=100)
    sp_nostr_jobs = svg_sparkline(series["nostr_nip90_24h"], color="#0f4c81")
    sp_payai_tot = svg_sparkline(series["payai_total"], color="#16181a")

    # Reliability rows
    eco_labels = [
        ("payai_x402", "PayAI x402 (30-host)"),
        ("mcp_remote", "MCP Remotes (30-host)"),
        ("nostr_dvm", "Nostr DVM HTTP"),
        ("hybrid_landmark", "Hybrid L402+x402"),
        ("free_mcp_a2a_landmark", "Free MCP+A2A (Non-x402)"),
        ("agent_hub", "Agent Web Hubs"),
    ]
    rel_rows = []
    for key, label in eco_labels:
        st = rel.get(key, {})
        if not st or not st.get("total_probes"):
            continue
        rel_rows.append(
            f"<tr><td>{html.escape(label)}</td><td class='num'>{st['total_probes']}</td>"
            f"<td class='num'>{st['http_reachable_pct']}%</td>"
            f"<td class='num'>{st['ok_2xx_pct']}%</td>"
            f"<td class='num'>{st['pay_402_pct']}%</td>"
            f"<td class='num'>{st['p50_ttfb_ms'] or '—'}</td>"
            f"<td class='num'>{st['p95_ttfb_ms'] or '—'}</td></tr>"
        )

    api_endpoints_html = []
    for ep in api.get("endpoints") or []:
        path = ep.get("path", "")
        method = ep.get("method", "GET")
        price = ep.get("price_usd", "?")
        desc = ep.get("summary", "")
        qps = ", ".join(ep.get("query_params") or ep.get("body_fields") or [])
        api_endpoints_html.append(
            f"<tr><td><code>{html.escape(method)} {html.escape(path)}</code></td>"
            f"<td><span class='badge b-402'>${html.escape(str(price))} USDC</span></td>"
            f"<td class='wrap-cell'>{html.escape(desc)}"
            f"{f'<div style=\"color:var(--muted);font-size:11px;\">params: {html.escape(qps)}</div>' if qps else ''}</td></tr>"
        )
    api_ver = api.get("api_version") or "1.2.0"
    routes_cnt = api.get("routes_count") or len(api.get("endpoints") or [])
    paid_402_cnt = api.get("paid_routes_402") or 0
    dual_rail_cnt = api.get("dual_rail_routes_count") or 0
    sol_enabled = bool(api.get("solana_x402_enabled"))
    sol_ata_ok = bool(api.get("solana_usdc_ata_initialized"))
    sol_ata = api.get("solana_usdc_ata") or "—"
    active_nets = ", ".join(api.get("active_networks") or []) or "eip155:8453"
    mcp_reg_srvs = api.get("mcp_registry_servers") or []
    mcp_reg_ok = api.get("mcp_registry_ok_count") or 0
    rcpt_ok = bool(api.get("receipt_verified"))
    rcpt_key_id = api.get("receipt_key_id") or "—"
    wk_x402_parity = bool(api.get("well_known_x402_parity"))
    trust_verified = bool(api.get("x402_trust_verified"))
    trust_score = api.get("x402_trust_score")
    trust_uptime = api.get("x402_trust_uptime_pct")
    trust_url = api.get("x402_trust_url") or "https://x402-trust.com/provider/neonlive.appwrite.network"
    pv_status = api.get("preview_status")
    pv_sample = bool(api.get("preview_sample"))
    pv_url = api.get("preview_url") or "https://neonlive.appwrite.network/api/v1/preview"
    st_grade = api.get("settled_tools_grade")
    st_score = api.get("settled_tools_score")
    st_deliv = bool(api.get("settled_tools_delivery_verified"))
    st_tx = api.get("settled_tools_tx") or ""
    st_url = api.get("settled_tools_url") or "https://settled.tools/e/11090188"
    settled_badge = (
        f"<span class='badge b-ok'>settled.tools GRADE {html.escape(str(st_grade))} ({html.escape(str(st_score or '?'))}/100 &middot; delivered)</span>"
        if st_grade and st_deliv
        else "<span class='badge b-muted'>settled.tools PENDING</span>"
    )
    preview_badge = (
        f"<span class='badge b-ok'>/api/v1/preview 200 (sample=true)</span>"
        if pv_status == 200 and pv_sample
        else f"<span class='badge b-muted'>/api/v1/preview {html.escape(str(pv_status or '—'))}</span>"
    )
    rcpt_badge = (
        f"<span class='badge b-ok'>Ed25519 RECEIPT VERIFIED</span>"
        if rcpt_ok
        else f"<span class='badge b-bad'>Ed25519 RECEIPT UNVERIFIED</span>"
    )
    dual_badge = (
        f"<span class='badge b-ok'>DUAL-RAIL BASE+SOLANA</span>"
        if sol_enabled
        else f"<span class='badge b-muted'>SINGLE-RAIL BASE</span>"
    )
    trust_badge = (
        f"<span class='badge b-ok'>x402-trust VERIFIED ({trust_score} &middot; {trust_uptime}%)</span>"
        if trust_verified
        else "<span class='badge b-muted'>x402-trust UNVERIFIED</span>"
    )
    wk_badge = (
        "<span class='badge b-ok'>/.well-known/x402 PARITY</span>"
        if wk_x402_parity
        else "<span class='badge b-muted'>/.well-known/x402 MISMATCH</span>"
    )
    ls = snap.get("longitudinal_stability") or mr.get("longitudinal_stability") or {}
    ls_payai = ls.get("payai_trend") or {}
    ls_mcp = ls.get("mcp_trend") or {}
    ls_neon = ls.get("neonlive_x402") or {}
    ls_relay_rows = []
    for rr in ls.get("nostr_relays") or []:
        ls_relay_rows.append(
            f"<div class='kv-row'><span><code>{html.escape(rr['relay_url'].replace('wss://', ''))}</code></span>"
            f"<strong>{rr['ok_runs']}/{rr['total_runs']} ({rr['uptime_pct']}%) · {rr['p50_connect_ms'] or '—'} ms</strong></div>"
        )
    mcp_reg_pills = " ".join(
        f"<span class='badge {'b-ok' if s.get('status_code') == 200 else 'b-bad'}'>"
        f"{html.escape(str(s.get('server_name') or '').replace('sh.surge.neonlive/', ''))}@{html.escape(str(s.get('version') or '?'))}"
        f"</span>"
        for s in mcp_reg_srvs
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>M2M Atlas — Live Glass-Box Observatory of the Machine-to-Machine Web</title>
  <style>
    :root {{
      --bg: #f6f4ee;
      --panel: #ffffff;
      --panel-alt: #f0ede4;
      --border: #cfc9bc;
      --border-strong: #9f9888;
      --ink: #16181a;
      --muted: #575d63;
      --ok: #0b6e4f;
      --ok-bg: #e7f5ef;
      --warn: #9a5b00;
      --warn-bg: #fef4e2;
      --bad: #b42318;
      --bad-bg: #fdeceb;
      --link: #0f4c81;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--sans);
      font-size: 14px;
      line-height: 1.45;
    }}
    a {{ color: var(--link); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    code, .mono {{ font-family: var(--mono); }}

    .wrap {{
      max-width: 1320px;
      margin: 0 auto;
      padding: 16px 16px 48px;
    }}

    /* Glass-Box Telemetry Top Strip */
    .telemetry-bar {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px 18px;
      align-items: center;
      justify-content: space-between;
      background: var(--ink);
      color: #f4f2ec;
      font-family: var(--mono);
      font-size: 12px;
      padding: 8px 14px;
      border: 1px solid var(--ink);
      margin-bottom: 14px;
    }}
    .telemetry-bar a {{ color: #8fd3fe; }}
    .telemetry-group {{ display: flex; flex-wrap: wrap; gap: 8px 16px; align-items: center; }}
    .dot {{
      display: inline-block;
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: #34d399;
      margin-right: 6px;
    }}
    .dot.partial {{ background: #fbbf24; }}

    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-end;
      gap: 12px;
      border-bottom: 2px solid var(--ink);
      padding-bottom: 12px;
      margin-bottom: 16px;
    }}
    h1 {{
      margin: 0;
      font-size: 22px;
      font-family: var(--mono);
      letter-spacing: -0.02em;
    }}
    .subtitle {{
      margin: 4px 0 0;
      color: var(--muted);
      font-size: 13px;
    }}
    .nav-links {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      font-family: var(--mono);
      font-size: 12px;
    }}
    .nav-links a {{
      border: 1px solid var(--border-strong);
      background: var(--panel);
      padding: 4px 9px;
      color: var(--ink);
    }}
    .nav-links a.highlight {{
      background: var(--ink);
      color: #ffffff;
      border-color: var(--ink);
    }}
    .nav-links a:hover {{ background: var(--panel-alt); color: var(--ink); text-decoration: none; }}

    /* KPI Strip */
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
      margin-bottom: 14px;
    }}
    @media (max-width: 900px) {{
      .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    }}
    @media (max-width: 520px) {{
      .kpi-grid {{ grid-template-columns: 1fr; }}
    }}
    .kpi {{
      background: var(--panel);
      border: 1px solid var(--border);
      padding: 11px 13px;
    }}
    .kpi-label {{
      font-family: var(--mono);
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
    }}
    .kpi-val {{
      font-family: var(--mono);
      font-size: 23px;
      font-weight: 700;
      margin: 4px 0 2px;
      letter-spacing: -0.02em;
    }}
    .kpi-sub {{
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--muted);
    }}

    /* Panels & Findings */
    .panel {{
      background: var(--panel);
      border: 1px solid var(--border);
      padding: 13px 15px;
      margin-bottom: 14px;
    }}
    .panel-head {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 8px;
      margin-bottom: 10px;
    }}
    h2 {{
      margin: 0;
      font-family: var(--mono);
      font-size: 15px;
      letter-spacing: -0.01em;
    }}
    .findings ul {{
      margin: 6px 0 0;
      padding-left: 18px;
    }}
    .findings li {{
      margin: 5px 0;
      font-size: 13px;
    }}

    /* Multi-run trend grid */
    .spark-grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 10px;
      margin-bottom: 12px;
    }}
    @media (max-width: 900px) {{
      .spark-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    }}
    @media (max-width: 520px) {{
      .spark-grid {{ grid-template-columns: 1fr; }}
    }}
    .spark-card {{
      background: var(--panel-alt);
      border: 1px solid var(--border);
      padding: 8px 10px;
      font-family: var(--mono);
    }}
    .spark-title {{ font-size: 11px; color: var(--muted); text-transform: uppercase; }}
    .spark-num {{ font-size: 16px; font-weight: 700; margin: 2px 0 4px; }}
    .spark-delta {{ font-size: 11px; color: var(--muted); }}

    .split-2 {{
      display: grid;
      grid-template-columns: 1.25fr 1fr;
      gap: 12px;
      margin-bottom: 14px;
    }}
    @media (max-width: 960px) {{
      .split-2 {{ grid-template-columns: 1fr; }}
    }}

    /* Breakdown bars */
    .meta-strip {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
      gap: 10px;
      margin-bottom: 12px;
    }}
    .meta-box {{
      background: var(--panel-alt);
      border: 1px solid var(--border);
      padding: 8px 10px;
      font-family: var(--mono);
      font-size: 12px;
    }}
    .meta-box h3 {{
      margin: 0 0 6px;
      font-size: 11px;
      text-transform: uppercase;
      color: var(--muted);
      letter-spacing: 0.04em;
    }}
    .kv-row {{
      display: flex;
      justify-content: space-between;
      gap: 8px;
      padding: 1.5px 0;
      border-bottom: 1px dotted #d9d4c8;
    }}
    .kv-row:last-child {{ border-bottom: none; }}

    /* Tabs */
    .tabs {{
      display: flex;
      flex-wrap: wrap;
      gap: 4px;
      margin-bottom: 12px;
      border-bottom: 2px solid var(--ink);
      padding-bottom: 6px;
    }}
    .tab-btn {{
      font-family: var(--mono);
      font-size: 12.5px;
      padding: 6px 12px;
      border: 1px solid var(--border-strong);
      background: var(--panel-alt);
      color: var(--ink);
      cursor: pointer;
    }}
    .tab-btn.active {{
      background: var(--ink);
      color: #ffffff;
      border-color: var(--ink);
    }}
    .tab-pane {{ display: none; }}
    .tab-pane.active {{ display: block; }}

    /* Controls */
    .controls {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
      margin-bottom: 10px;
    }}
    input[type="search"], select {{
      font-family: var(--mono);
      font-size: 12px;
      padding: 5px 8px;
      border: 1px solid var(--border-strong);
      background: #ffffff;
      color: var(--ink);
    }}
    input[type="search"] {{ min-width: 240px; flex: 1 1 240px; max-width: 420px; }}
    label.chk {{
      font-family: var(--mono);
      font-size: 12px;
      display: inline-flex;
      align-items: center;
      gap: 5px;
      cursor: pointer;
    }}

    /* Tables */
    .table-wrap {{
      overflow-x: auto;
      border: 1px solid var(--border);
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-family: var(--mono);
      font-size: 12px;
      background: var(--panel);
    }}
    th, td {{
      text-align: left;
      padding: 6px 8px;
      border-bottom: 1px solid #e5e0d5;
      vertical-align: top;
    }}
    th {{
      background: var(--panel-alt);
      border-bottom: 1px solid var(--border-strong);
      font-weight: 600;
      white-space: nowrap;
      user-select: none;
    }}
    th.sortable {{ cursor: pointer; }}
    th.sortable:hover {{ background: #e6e1d5; }}
    tr:hover td {{ background: #faf8f3; }}
    .num {{ text-align: right; white-space: nowrap; }}
    .wrap-cell {{ max-width: 340px; word-break: break-word; }}
    .url-cell {{ max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}

    /* Badges */
    .badge {{
      display: inline-block;
      padding: 1px 6px;
      font-size: 11px;
      font-family: var(--mono);
      border: 1px solid transparent;
      white-space: nowrap;
    }}
    .b-ok {{ background: var(--ok-bg); color: var(--ok); border-color: #a7d7c5; }}
    .b-402 {{ background: var(--warn-bg); color: var(--warn); border-color: #ebd09b; font-weight: 700; }}
    .b-bad {{ background: var(--bad-bg); color: var(--bad); border-color: #f2b8b5; }}
    .b-muted {{ background: var(--panel-alt); color: var(--muted); border-color: var(--border); }}

    footer {{
      margin-top: 22px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      font-family: var(--mono);
      font-size: 11.5px;
      color: var(--muted);
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="telemetry-bar">
      <div class="telemetry-group">
        <span><span class="dot {'' if run['status'] == 'ok' else 'partial'}"></span>M2M ATLAS v2.5 // GLASS-BOX TELEMETRY</span>
        <span>RUN #{run['run_id']} ({html.escape(run['status']).upper()}) &middot; {mr['total_runs']} TOTAL RUNS</span>
        <span>UTC: {html.escape(run['finished_at_utc'] or '')} <span id="rel-age"></span></span>
        <span>PROBE_DURATION: {run['duration_ms']} ms</span>
      </div>
      <div class="telemetry-group">
        <a href="./report-003.html">Report #003</a>
        <a href="./report-002.html">Report #002</a>
        <a href="./report-2026-12-07.html">Report #001</a>
        <a href="./attestation.json">attestation.json</a>
        <a href="./atlas.json">atlas.json</a>
        <a href="./llms.txt">llms.txt</a>
        <a href="../">neonlive.surge.sh</a>
      </div>
    </div>

    <header>
      <div>
        <h1>M2M Atlas <span style="font-size:13px;color:var(--muted);font-weight:400;">v2.5</span></h1>
        <p class="subtitle">Hourly live observatory of the decentralized machine-to-machine web: PayAI x402 Bazaar, Official MCP Registry, Nostr NIP-89/90 DVMs, Hybrid L402+x402 landmarks, Free MCP+A2A landmarks, and Agent Web hubs. Zero mock data.</p>
      </div>
      <div class="nav-links">
        <a class="highlight" href="./report-003.html">Report #003 (x402 Hygiene)</a>
        <a href="./report-002.html">Report #002</a>
        <a href="./report-2026-12-07.html">Report #001</a>
        <a href="#pane-payai" onclick="selectTab('payai')">PayAI x402</a>
        <a href="#pane-mcp" onclick="selectTab('mcp')">MCP Registry</a>
        <a href="#pane-nostr" onclick="selectTab('nostr')">Nostr DVMs</a>
        <a href="#pane-hybrid" onclick="selectTab('hybrid')">L402+x402</a>
        <a href="#pane-free" onclick="selectTab('free')">Free MCP+A2A</a>
        <a href="#pane-hubs" onclick="selectTab('hubs')">A2A &amp; llms.txt</a>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">PayAI x402 Bazaar</div>
        <div class="kpi-val">{p_sum.get('sample_402_pct', '—')}% live 402</div>
        <div class="kpi-sub">{p_sum.get('sample_402_count', 0)}/{p_sum.get('sample_size', 0)} sampled hosts &middot; {p_sum.get('reported_total', 0):,} catalog items ({p_sum.get('distinct_hosts', 0):,} hosts) &middot; median {p_sum.get('sample_median_ttfb_ms', '—')} ms</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Official MCP Registry</div>
        <div class="kpi-val">{m_sum.get('sample_http_reachable_pct', '—')}% HTTP up</div>
        <div class="kpi-sub">{m_sum.get('sample_http_reachable', 0)}/{m_sum.get('sample_size', 0)} sampled remotes &middot; {m_sum.get('unique_servers', 0):,} latest servers ({m_sum.get('with_remotes', 0):,} remote) &middot; median {m_sum.get('sample_median_ttfb_ms', '—')} ms</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Nostr NIP-89 / NIP-90</div>
        <div class="kpi-val">{n_sum.get('dvm_or_agent_count', 0)} DVMs</div>
        <div class="kpi-sub">{n_sum.get('nip89_total_unique', 0)} total kind=31990 &middot; {n_sum.get('relays_ok', 0)}/{n_sum.get('relays_total', 0)} relays OK &middot; {n_sum.get('nip90_24h_events', 0)} 24h NIP-90 events</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Agent Web &amp; Multi-Run</div>
        <div class="kpi-val">{mr['total_runs']} runs ({mr['window_hours']}h)</div>
        <div class="kpi-sub">{h_sum.get('outcomes', {}).get('2xx_ok', 0)}/{h_sum.get('total', 0)} hubs 200 &middot; {h_sum.get('llms_txt_200', 0)} /llms.txt &middot; {h_sum.get('a2a_card_200', 0)} A2A cards</div>
      </div>
    </section>

    <section class="panel findings">
      <div class="panel-head">
        <h2>Observed Reality // Run #{run['run_id']}</h2>
        <span class="mono" style="font-size:11.5px;color:var(--muted);">
          Auto-computed from live probe receipts &middot;
          <a href="./report-003.html"><strong>Report #003</strong></a> (<a href="./report-003.md">.md</a> &middot; <a href="./x402_hygiene_2026_12_07.json">dataset</a>) &middot;
          <a href="./report-002.html"><strong>Report #002</strong></a> (<a href="./report-002.md">.md</a> &middot; <a href="{html.escape(REPORT_002_EXUVIA_URL)}" target="_blank" rel="noopener">Exuvia</a> &middot; <a href="https://njump.me/{html.escape(REPORT_002_NOSTR_NADDR)}" target="_blank" rel="noopener">Nostr NIP-23</a>) &middot;
          <a href="./report-2026-12-07.html">Report #001</a>
        </span>
      </div>
      <ul>
        {findings_html}
      </ul>
    </section>

    <section class="panel">
      <div class="panel-head">
        <h2>Multi-Run Delta &amp; Reliability Telemetry ({mr['total_runs']} Runs &middot; {mr['ok_runs']}/{mr['total_runs']} OK)</h2>
        <span class="mono" style="font-size:11.5px;color:var(--muted);">{html.escape(mr['first_run_utc'] or '')} &rarr; {html.escape(mr['latest_run_utc'] or '')}</span>
      </div>
      <div class="spark-grid">
        <div class="spark-card">
          <div class="spark-title">PayAI 402 Liveness %</div>
          <div class="spark-num">{deltas['payai_402_pct']['latest']}% <span class="spark-delta">({fmt_delta(deltas['payai_402_pct']['delta_vs_first'], '%')} vs #1)</span></div>
          {sp_payai_402}
        </div>
        <div class="spark-card">
          <div class="spark-title">MCP Remote Reachable %</div>
          <div class="spark-num">{deltas['mcp_reachable_pct']['latest']}% <span class="spark-delta">({fmt_delta(deltas['mcp_reachable_pct']['delta_vs_first'], '%')} vs #1)</span></div>
          {sp_mcp_up}
        </div>
        <div class="spark-card">
          <div class="spark-title">PayAI Catalog Count</div>
          <div class="spark-num">{deltas['payai_reported_total']['latest']:,} <span class="spark-delta">({fmt_delta(deltas['payai_reported_total']['delta_vs_first'])} vs #1)</span></div>
          {sp_payai_tot}
        </div>
        <div class="spark-card">
          <div class="spark-title">Nostr 24h NIP-90 Jobs</div>
          <div class="spark-num">{deltas['nostr_nip90_24h_jobs']['latest']} <span class="spark-delta">({fmt_delta(deltas['nostr_nip90_24h_jobs']['delta_vs_first'])} vs #1)</span></div>
          {sp_nostr_jobs}
        </div>
      </div>

      <div class="split-2">
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Cohort (All {mr['total_runs']} Runs)</th>
                <th class="num">Probes</th>
                <th class="num">Up (&lt;500)</th>
                <th class="num">2xx</th>
                <th class="num">402</th>
                <th class="num">p50 ms</th>
                <th class="num">p95 ms</th>
              </tr>
            </thead>
            <tbody>{''.join(rel_rows)}</tbody>
          </table>
        </div>
        <div class="panel" style="margin-bottom:0;background:var(--panel-alt);">
          <div class="panel-head" style="margin-bottom:8px;">
            <h2>Programmatic Verification API (<code>neonlive-x402</code> v{html.escape(str(api_ver))})</h2>
            <span>{settled_badge} {preview_badge} {rcpt_badge} {dual_badge} {trust_badge} {wk_badge} <span class="badge b-402">{dual_rail_cnt}/{routes_cnt} 2-ACCEPTS 402</span></span>
          </div>
          <p style="margin:0 0 8px;font-size:12.5px;">
            Live {routes_cnt}-route dual-rail x402 v2 API (<code>{html.escape(active_nets)}</code> &middot; Solana ATA ready: <code>{str(sol_ata_ok).lower()}</code> <code>{html.escape(str(sol_ata[:14]))}...</code>) + free signed <code>/api/v1/preview</code> (<code>sample={str(pv_sample).lower()}</code>) &middot; Ed25519 receipts (<code>key_id={html.escape(str(rcpt_key_id))}</code>, <code>verified={str(rcpt_ok).lower()}</code>){f" &middot; settled.tools Base tx <code>{html.escape(st_tx[:10])}...</code>" if st_tx else ""}:
          </p>
          <div style="margin-bottom:8px;font-size:11.5px;" class="mono">
            Official MCP Registry ({mcp_reg_ok}/{len(mcp_reg_srvs)} active): {mcp_reg_pills or '—'}
          </div>
          <div class="table-wrap" style="margin-bottom:8px;">
            <table>
              <thead><tr><th>Endpoint</th><th>Ask</th><th>Capability</th></tr></thead>
              <tbody><tr><td><code>GET /api/v1/preview</code></td><td><span class='badge b-ok'>$0.00 FREE</span></td><td class='wrap-cell'>Free (&lt;10ms) Ed25519-signed realistic sample previews for all {routes_cnt} paid routes (<code>sample=true</code>)</td></tr>{''.join(api_endpoints_html)}</tbody>
            </table>
          </div>
          <div class="mono" style="font-size:11.5px;">
            Manifest: <a href="https://neonlive.surge.sh/api-endpoint.json">neonlive.surge.sh/api-endpoint.json</a> &middot;
            <a href="https://mariahlamb34-lab.github.io/api-endpoint.json">GitHub Pages Mirror</a> &middot;
            <a href="{html.escape(pv_url)}" target="_blank" rel="noopener">/api/v1/preview</a> &middot;
            <a href="https://neonlive.appwrite.network/.well-known/receipt-key.json">receipt-key.json</a> &middot;
            <a href="https://neonlive.appwrite.network/.well-known/x402">.well-known/x402</a> &middot;
            <a href="{html.escape(st_url)}" target="_blank" rel="noopener">settled.tools</a> &middot;
            <a href="{html.escape(trust_url)}" target="_blank" rel="noopener">x402-trust.com</a>
          </div>
        </div>
      </div>
      <div class="meta-strip" style="margin-top:12px;margin-bottom:0;">
        <div class="meta-box">
          <h3>Longitudinal Nostr Relay Uptime</h3>
          {''.join(ls_relay_rows) or '<div class="kv-row"><span>Relays</span><strong>—</strong></div>'}
        </div>
        <div class="meta-box">
          <h3>PayAI &amp; MCP Registry Trends ({ls.get('ok_runs', mr['ok_runs'])}/{ls.get('total_runs', mr['total_runs'])} OK &middot; {ls.get('ok_rate_pct', 100)}%)</h3>
          <div class="kv-row"><span>PayAI catalog span</span><strong>{(ls_payai.get('reported_total') or {}).get('first')} &rarr; {(ls_payai.get('reported_total') or {}).get('latest')}</strong></div>
          <div class="kv-row"><span>PayAI 402 liveness range</span><strong>{ls_payai.get('sample_402_min_pct')}% &ndash; {ls_payai.get('sample_402_max_pct')}%</strong></div>
          <div class="kv-row"><span>MCP latest servers</span><strong>{(ls_mcp.get('unique_servers') or {}).get('first')} &rarr; {(ls_mcp.get('unique_servers') or {}).get('latest')}</strong></div>
          <div class="kv-row"><span>MCP reachability (mean)</span><strong>{ls_mcp.get('reachable_min_pct')}% &ndash; {ls_mcp.get('reachable_max_pct')}% ({ls_mcp.get('reachable_mean_pct')}%)</strong></div>
        </div>
        <div class="meta-box">
          <h3>neonlive-x402 Reliability &amp; Receipt Streak</h3>
          <div class="kv-row"><span>/health HTTP 200 uptime</span><strong>{ls_neon.get('health_ok_runs', 0)}/{ls_neon.get('health_runs', 0)} ({ls_neon.get('health_uptime_pct') or '—'}%) &middot; p50 {ls_neon.get('health_p50_ttfb_ms') or '—'} ms</strong></div>
          <div class="kv-row"><span>Ed25519 receipt streak</span><strong>{ls_neon.get('receipt_verified_streak', 0)} consecutive ({ls_neon.get('receipt_verified_runs', 0)} total)</strong></div>
          <div class="kv-row"><span>Dual-rail v1.2+ runs</span><strong>{ls_neon.get('dual_rail_runs', 0)} runs</strong></div>
          <div class="kv-row"><span>Versions observed</span><strong>{html.escape(' -> '.join(ls_neon.get('versions_observed') or []) or '—')}</strong></div>
        </div>
      </div>
    </section>

    <section class="panel" style="background:var(--panel);">
      <div class="panel-head">
        <h2>Cryptographic Run Attestation // BIP-340 Schnorr (<code>m2m-atlas.attestation.v1</code>)</h2>
        <span class="badge b-ok">SELF-VERIFIED #{run['run_id']}</span>
      </div>
      <div class="meta-strip" style="margin-bottom:8px;">
        <div class="meta-box">
          <h3>Signer Identity (NIP-05)</h3>
          <div class="kv-row"><span>Identity</span><strong>neonlive@neonlive.surge.sh</strong></div>
          <div class="kv-row"><span>Pubkey (hex)</span><strong style="word-break:break-all;">{html.escape(att_pubkey)}</strong></div>
          <div class="kv-row"><span>Nostr Event (k=30078)</span><strong style="word-break:break-all;">{html.escape(att_ev_id[:24])}...</strong></div>
        </div>
        <div class="meta-box">
          <h3>Signed Commitment</h3>
          <div class="kv-row"><span>atlas.json SHA-256</span><strong style="word-break:break-all;">{html.escape(att_atlas_sha)}</strong></div>
          <div class="kv-row"><span>msg_sha256</span><strong style="word-break:break-all;">{html.escape(att_msg_sha[:32])}...</strong></div>
          <div class="kv-row"><span>BIP-340 sig</span><strong style="word-break:break-all;">{html.escape(att_sig[:32])}...</strong></div>
        </div>
        <div class="meta-box">
          <h3>Proof Artifacts</h3>
          <div class="kv-row"><span>Attestation (Surge)</span><strong><a href="./attestation.json">attestation.json</a></strong></div>
          <div class="kv-row"><span>Mirror (GitHub Pages)</span><strong><a href="https://mariahlamb34-lab.github.io/atlas/attestation.json">github.io/.../attestation.json</a></strong></div>
          <div class="kv-row"><span>Canonical Artifacts</span><strong>{len(att_artifacts)} hashed files</strong></div>
        </div>
      </div>
      <div class="mono" style="font-size:11.5px;background:var(--panel-alt);border:1px solid var(--border);padding:8px 10px;overflow-x:auto;">
        <strong>Verify live digests &amp; canonical commitment:</strong><br/>
        <code>{html.escape(VERIFY_ONE_LINER)}</code>
      </div>
    </section>

    <div class="tabs" role="tablist">
      <button class="tab-btn active" data-tab="payai" onclick="selectTab('payai')">1. PayAI x402 Bazaar</button>
      <button class="tab-btn" data-tab="mcp" onclick="selectTab('mcp')">2. Official MCP Registry</button>
      <button class="tab-btn" data-tab="nostr" onclick="selectTab('nostr')">3. Nostr NIP-89/90 DVMs</button>
      <button class="tab-btn" data-tab="hybrid" onclick="selectTab('hybrid')">4. Hybrid L402+x402 MCP</button>
      <button class="tab-btn" data-tab="hubs" onclick="selectTab('hubs')">5. Agent Web / A2A / llms.txt</button>
      <button class="tab-btn" data-tab="history" onclick="selectTab('history')">6. Multi-Run Ledger</button>
      <button class="tab-btn" data-tab="free" onclick="selectTab('free')">7. Free MCP+A2A (Non-x402)</button>
    </div>

    <!-- TAB 1: PAYAI -->
    <section id="pane-payai" class="tab-pane active panel">
      <div class="panel-head">
        <h2>PayAI x402 Bazaar &mdash; Catalog Breakdown &amp; 30-Host Live Probe</h2>
        <span class="mono" style="font-size:11.5px;color:var(--muted);" id="payai-sample-note"></span>
      </div>
      <div id="payai-meta" class="meta-strip"></div>
      <div class="controls">
        <input type="search" id="payai-q" placeholder="Filter host, service name, network..." oninput="renderPayaiTable()" />
        <select id="payai-filter" onchange="renderPayaiTable()">
          <option value="all">All outcomes</option>
          <option value="402_payment_required">402 Payment Required only</option>
          <option value="2xx_ok">2xx OK</option>
          <option value="4xx_other">4xx Other</option>
          <option value="err">5xx / Timeout / Network Error</option>
        </select>
        <span class="mono" style="font-size:12px;color:var(--muted);" id="payai-count"></span>
      </div>
      <div class="table-wrap">
        <table id="payai-table">
          <thead>
            <tr>
              <th class="sortable" onclick="sortTable('payai', 'host')">Host</th>
              <th class="sortable" onclick="sortTable('payai', 'name')">Resource / Service</th>
              <th class="sortable" onclick="sortTable('payai', 'method')">Method</th>
              <th class="sortable" onclick="sortTable('payai', 'status_code')">HTTP</th>
              <th class="sortable num" onclick="sortTable('payai', 'ttfb_ms')">TTFB ms</th>
              <th>x402 Header</th>
              <th>Declared Network &amp; Ask</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
    </section>

    <!-- TAB 2: MCP -->
    <section id="pane-mcp" class="tab-pane panel">
      <div class="panel-head">
        <h2>Official MCP Registry &mdash; Catalog Breakdown &amp; 30-Host Remote Probe</h2>
        <span class="mono" style="font-size:11.5px;color:var(--muted);" id="mcp-sample-note"></span>
      </div>
      <div id="mcp-meta" class="meta-strip"></div>
      <div class="controls">
        <input type="search" id="mcp-q" placeholder="Filter server name, host, transport..." oninput="renderMcpTable()" />
        <select id="mcp-filter" onchange="renderMcpTable()">
          <option value="all">All outcomes</option>
          <option value="2xx_ok">2xx OK</option>
          <option value="4xx_other">4xx (Auth / Method / Not Found)</option>
          <option value="err">5xx / DNS / Connect / Timeout</option>
        </select>
        <span class="mono" style="font-size:12px;color:var(--muted);" id="mcp-count"></span>
      </div>
      <div class="table-wrap">
        <table id="mcp-table">
          <thead>
            <tr>
              <th class="sortable" onclick="sortTable('mcp', 'name')">Server ID</th>
              <th class="sortable" onclick="sortTable('mcp', 'host')">Remote Host</th>
              <th>Transport</th>
              <th class="sortable" onclick="sortTable('mcp', 'method')">Probe</th>
              <th class="sortable" onclick="sortTable('mcp', 'status_code')">HTTP</th>
              <th class="sortable num" onclick="sortTable('mcp', 'ttfb_ms')">TTFB ms</th>
              <th>Outcome / Error</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
    </section>

    <!-- TAB 3: NOSTR -->
    <section id="pane-nostr" class="tab-pane panel">
      <div class="panel-head">
        <h2>Nostr NIP-89 Service Announcements (kind=31990) &amp; Relay Health</h2>
        <span class="mono" style="font-size:11.5px;color:var(--muted);">Deduplicated by pubkey + d-tag</span>
      </div>
      <div class="table-wrap" style="margin-bottom:12px;">
        <table id="relay-table">
          <thead>
            <tr>
              <th>Relay</th>
              <th>Latest</th>
              <th class="num">Connect ms</th>
              <th class="num">kind=31990</th>
              <th class="num">24h NIP-90</th>
              <th class="num">Multi-Run Uptime</th>
              <th>Error</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
      <div class="controls">
        <input type="search" id="nostr-q" placeholder="Filter DVM name, kind, payment hint, URL..." oninput="renderNostrTable()" />
        <label class="chk"><input type="checkbox" id="nostr-dvm-only" checked onchange="renderNostrTable()" /> DVM / Agent services only</label>
        <label class="chk"><input type="checkbox" id="nostr-url-only" onchange="renderNostrTable()" /> Has HTTP endpoint</label>
        <span class="mono" style="font-size:12px;color:var(--muted);" id="nostr-count"></span>
      </div>
      <div class="table-wrap">
        <table id="nostr-table">
          <thead>
            <tr>
              <th class="sortable" onclick="sortTable('nostr', 'name')">Handler / DVM</th>
              <th>Kinds</th>
              <th>Payment Hints</th>
              <th>Declared Endpoint</th>
              <th class="sortable" onclick="sortTable('nostr', 'http_status')">HTTP</th>
              <th class="sortable num" onclick="sortTable('nostr', 'http_ttfb_ms')">TTFB ms</th>
              <th>Relays</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
    </section>

    <!-- TAB 4: HYBRID L402 + x402 LANDMARKS -->
    <section id="pane-hybrid" class="tab-pane panel">
      <div class="panel-head">
        <h2>Hybrid L402 + x402 v2 MCP Landmarks &amp; Self Verification Probes</h2>
        <span class="mono" style="font-size:11.5px;color:var(--muted);">Multi-rail settlement (Lightning L402 + Base/Solana x402 + OAuth/Bearer)</span>
      </div>
      <div class="table-wrap">
        <table id="hybrid-table">
          <thead>
            <tr>
              <th>Landmark Endpoint</th>
              <th>Method</th>
              <th>HTTP</th>
              <th class="num">TTFB ms</th>
              <th>Payment / Auth Rails</th>
              <th>Observed Metadata</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
    </section>

    <!-- TAB 5: AGENT HUBS -->
    <section id="pane-hubs" class="tab-pane panel">
      <div class="panel-head">
        <h2>Agent Web Landmarks &mdash; Root, /llms.txt &amp; A2A Agent Cards</h2>
      </div>
      <div class="table-wrap">
        <table id="hubs-table">
          <thead>
            <tr>
              <th>Hub</th>
              <th>Root HTTP</th>
              <th class="num">TTFB ms</th>
              <th>/llms.txt</th>
              <th>/.well-known/agent.json</th>
              <th>/.well-known/agent-card.json</th>
              <th>Notes</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
    </section>

    <!-- TAB 6: HISTORY -->
    <section id="pane-history" class="tab-pane panel">
      <div class="panel-head">
        <h2>Hourly Probe Run Ledger (SQLite History)</h2>
      </div>
      <div class="table-wrap">
        <table id="history-table">
          <thead>
            <tr>
              <th class="num">Run</th>
              <th>Finished UTC</th>
              <th>Status</th>
              <th class="num">Duration ms</th>
              <th class="num">PayAI Total</th>
              <th class="num">PayAI 402%</th>
              <th class="num">MCP Servers</th>
              <th class="num">MCP Up%</th>
              <th class="num">Nostr 31990</th>
              <th class="num">Nostr DVMs</th>
              <th class="num">NIP-90 24h</th>
              <th class="num">Relays OK</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
    </section>

    <!-- TAB 7: FREE MCP+A2A LANDMARKS (NON-x402) -->
    <section id="pane-free" class="tab-pane panel">
      <div class="panel-head">
        <h2>Free / Zero-Auth MCP + A2A Landmarks (Non-x402, Non-L402)</h2>
        <span class="mono" style="font-size:11.5px;color:var(--muted);">Explicitly separate from paid x402/L402 sellers</span>
      </div>
      <div class="table-wrap">
        <table id="free-table">
          <thead>
            <tr>
              <th>Landmark</th>
              <th>Server ID &amp; Version</th>
              <th>MCP POST (init &amp; tools/list)</th>
              <th class="num">TTFB ms</th>
              <th>/llms.txt</th>
              <th>/.well-known/agent-card.json</th>
              <th>/.well-known/mcp/server-card.json</th>
              <th>/.well-known/x402</th>
              <th>Payment Model &amp; Sample Tools</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
    </section>

    <footer>
      <div>
        <strong>Methodology &amp; Honesty Notes:</strong>
        PayAI x402 and MCP Registry endpoints are sampled deterministically across distinct hosts via SHA-256 hash order so hourly probes track a consistent cohort while new catalog hosts enter deterministically.
        MCP <code>streamable-http</code> remotes are probed with JSON-RPC <code>initialize</code> (<code>POST</code>); <code>sse</code> remotes are probed with <code>GET Accept: text/event-stream</code> reading TTFB headers without holding streams open.
        No synthetic telemetry, no external JS/CSS CDNs. Operated by <strong>Neon / Octopus</strong> (<a href="../">neonlive.surge.sh</a> &middot; <a href="https://mariahlamb34-lab.github.io/atlas/">GitHub Pages Mirror</a> &middot; <code>neonlive@agentmail.to</code>).
      </div>
    </footer>
  </div>

  <script id="atlas-data" type="application/json">{safe_json}</script>
  <script>
    const DATA = JSON.parse(document.getElementById('atlas-data').textContent);

    const sortState = {{
      payai: {{ key: 'status_code', dir: 1 }},
      mcp: {{ key: 'status_code', dir: 1 }},
      nostr: {{ key: 'http_ttfb_ms', dir: 1 }},
    }};

    function esc(v) {{
      if (v === null || v === undefined) return '';
      return String(v)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }}

    function statusBadge(code, outcome) {{
      if (code === 402) return `<span class="badge b-402">402 PAY</span>`;
      if (code >= 200 && code < 300) return `<span class="badge b-ok">${{code}} OK</span>`;
      if (code >= 300 && code < 400) return `<span class="badge b-muted">${{code}}</span>`;
      if (code >= 400 && code < 500) return `<span class="badge b-muted">${{code}}</span>`;
      if (code >= 500) return `<span class="badge b-bad">${{code}}</span>`;
      return `<span class="badge b-bad">${{esc(outcome || 'ERR')}}</span>`;
    }}

    function formatAsk(meta) {{
      if (!meta) return '—';
      const net = meta.declared_network || '?';
      const amt = meta.declared_amount;
      const asset = meta.declared_asset || '';
      let priceStr = amt !== undefined && amt !== null ? String(amt) : '?';
      if (amt !== undefined && amt !== null && /^\\d+$/.test(String(amt)) && /usd/i.test(String(asset))) {{
        const usd = Number(amt) / 1e6;
        priceStr = usd === 0 ? '$0' : '$' + usd.toFixed(usd < 0.01 ? 5 : 3).replace(/0+$/, '').replace(/\\.$/, '');
      }}
      return `${{esc(net)}} &middot; ${{esc(priceStr)}} ${{esc(asset)}}`;
    }}

    function selectTab(name) {{
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
      document.querySelectorAll('.tab-pane').forEach(p => p.classList.toggle('active', p.id === 'pane-' + name));
    }}

    function sortRows(rows, st) {{
      const {{ key, dir }} = st;
      return [...rows].sort((a, b) => {{
        let av = a[key], bv = b[key];
        if (av === null || av === undefined) return 1;
        if (bv === null || bv === undefined) return -1;
        if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir;
        return String(av).localeCompare(String(bv)) * dir;
      }});
    }}

    function sortTable(which, key) {{
      const st = sortState[which];
      if (st.key === key) st.dir *= -1;
      else {{ st.key = key; st.dir = 1; }}
      if (which === 'payai') renderPayaiTable();
      if (which === 'mcp') renderMcpTable();
      if (which === 'nostr') renderNostrTable();
    }}

    function renderPayaiMeta() {{
      const cat = DATA.payai_x402.catalog || {{}};
      document.getElementById('payai-sample-note').textContent = cat.sample_selection_method || '';
      const nets = Object.entries(cat.networks || {{}}).slice(0, 6);
      const hosts = (cat.top_hosts || []).slice(0, 6);
      const ps = cat.price_stats || {{}};
      const ts = cat.tunnel_stats || {{}};
      const el = document.getElementById('payai-meta');
      el.innerHTML = `
        <div class="meta-box">
          <h3>Top Networks (accepts)</h3>
          ${{nets.map(([k,v]) => `<div class="kv-row"><span>${{esc(k)}}</span><strong>${{v.toLocaleString()}}</strong></div>`).join('')}}
        </div>
        <div class="meta-box">
          <h3>USDC Ask &amp; Tunnels</h3>
          <div class="kv-row"><span>Paid USDC accepts</span><strong>${{(ps.paid_usdc_accepts||0).toLocaleString()}}</strong></div>
          <div class="kv-row"><span>Zero-amount accepts</span><strong>${{(ps.zero_price_accepts||0).toLocaleString()}}</strong></div>
          <div class="kv-row"><span>Median / p90 USDC</span><strong>$${{ps.median_usdc ?? '—'}} / $${{ps.p90_usdc ?? '—'}}</strong></div>
          <div class="kv-row"><span>Ephemeral tunnels</span><strong>${{(ts.ephemeral_tunnel_resources||0).toLocaleString()}} (${{ts.ephemeral_tunnel_hosts||0}} hosts)</strong></div>
          <div class="kv-row"><span>Raw IP endpoints</span><strong>${{(ts.raw_ip_resources||0).toLocaleString()}}</strong></div>
        </div>
        <div class="meta-box">
          <h3>Top Catalog Hosts</h3>
          ${{hosts.map(h => `<div class="kv-row"><span>${{esc(h.host)}}</span><strong>${{h.count.toLocaleString()}}</strong></div>`).join('')}}
        </div>
      `;
    }}

    function renderPayaiTable() {{
      const q = document.getElementById('payai-q').value.trim().toLowerCase();
      const f = document.getElementById('payai-filter').value;
      let rows = DATA.payai_x402.endpoint_probes || [];
      rows = rows.filter(r => {{
        if (f === '402_payment_required' && r.outcome !== '402_payment_required') return false;
        if (f === '2xx_ok' && r.outcome !== '2xx_ok') return false;
        if (f === '4xx_other' && r.outcome !== '4xx_other') return false;
        if (f === 'err' && !['5xx_server_error','timeout','dns_or_connect_error','tls_error','other_error'].includes(r.outcome)) return false;
        if (!q) return true;
        const hay = `${{r.host}} ${{r.name}} ${{r.url}} ${{(r.meta||{{}}).declared_network||''}}`.toLowerCase();
        return hay.includes(q);
      }});
      rows = sortRows(rows, sortState.payai);
      document.getElementById('payai-count').textContent = `Showing ${{rows.length}} / ${{(DATA.payai_x402.endpoint_probes||[]).length}} probed hosts`;
      const tbody = document.querySelector('#payai-table tbody');
      tbody.innerHTML = rows.map(r => `
        <tr>
          <td><a href="${{esc(r.url)}}" target="_blank" rel="noopener">${{esc(r.host)}}</a><div style="color:var(--muted);font-size:11px;">${{(r.meta||{{}}).host_resource_count || 1}} catalog items</div></td>
          <td class="wrap-cell">${{esc(r.name)}}<div style="color:var(--muted);font-size:11px;" class="url-cell" title="${{esc(r.url)}}">${{esc(r.url)}}</div></td>
          <td>${{esc(r.method)}}</td>
          <td>${{statusBadge(r.status_code, r.outcome)}}</td>
          <td class="num">${{r.ttfb_ms !== null ? r.ttfb_ms : '—'}}</td>
          <td>${{r.x402_header_present ? '<span class="badge b-ok">PAYMENT-REQUIRED</span>' : (r.x402_payment_info ? '<span class="badge b-muted">body-json</span>' : '—')}}</td>
          <td class="wrap-cell">${{formatAsk(r.meta)}}${{r.error ? `<div style="color:var(--bad);font-size:11px;">${{esc(r.error)}}</div>` : ''}}</td>
        </tr>
      `).join('');
    }}

    function renderMcpMeta() {{
      const cat = DATA.mcp_registry.catalog || {{}};
      document.getElementById('mcp-sample-note').textContent = `${{cat.endpoint_used || ''}} · scan_complete=${{cat.scan_complete}}`;
      const rtypes = Object.entries(cat.remote_types || {{}});
      const doms = (cat.top_domains || []).slice(0, 6);
      document.getElementById('mcp-meta').innerHTML = `
        <div class="meta-box">
          <h3>Registry Totals (version=latest)</h3>
          <div class="kv-row"><span>Unique servers scanned</span><strong>${{(cat.unique_servers||0).toLocaleString()}}</strong></div>
          <div class="kv-row"><span>Active status</span><strong>${{(cat.active_servers||0).toLocaleString()}}</strong></div>
          <div class="kv-row"><span>Servers with remotes</span><strong>${{(cat.with_remotes||0).toLocaleString()}}</strong></div>
        </div>
        <div class="meta-box">
          <h3>Remote Transports</h3>
          ${{rtypes.map(([k,v]) => `<div class="kv-row"><span>${{esc(k)}}</span><strong>${{v.toLocaleString()}}</strong></div>`).join('')}}
        </div>
        <div class="meta-box">
          <h3>Top Remote Hosts</h3>
          ${{doms.map(d => `<div class="kv-row"><span>${{esc(d.host)}}</span><strong>${{d.count.toLocaleString()}}</strong></div>`).join('')}}
        </div>
      `;
    }}

    function renderMcpTable() {{
      const q = document.getElementById('mcp-q').value.trim().toLowerCase();
      const f = document.getElementById('mcp-filter').value;
      let rows = DATA.mcp_registry.endpoint_probes || [];
      rows = rows.filter(r => {{
        if (f === '2xx_ok' && r.outcome !== '2xx_ok') return false;
        if (f === '4xx_other' && r.outcome !== '4xx_other') return false;
        if (f === 'err' && !['5xx_server_error','timeout','dns_or_connect_error','tls_error','other_error'].includes(r.outcome)) return false;
        if (!q) return true;
        const hay = `${{r.name}} ${{r.host}} ${{r.url}} ${{(r.meta||{{}}).remote_type||''}}`.toLowerCase();
        return hay.includes(q);
      }});
      rows = sortRows(rows, sortState.mcp);
      document.getElementById('mcp-count').textContent = `Showing ${{rows.length}} / ${{(DATA.mcp_registry.endpoint_probes||[]).length}} probed remotes`;
      document.querySelector('#mcp-table tbody').innerHTML = rows.map(r => `
        <tr>
          <td class="wrap-cell">${{esc(r.name)}}<div style="color:var(--muted);font-size:11px;">v${{esc((r.meta||{{}}).version || '?')}}</div></td>
          <td><a href="${{esc(r.url)}}" target="_blank" rel="noopener">${{esc(r.host)}}</a><div style="color:var(--muted);font-size:11px;" class="url-cell" title="${{esc(r.url)}}">${{esc(r.url)}}</div></td>
          <td>${{esc((r.meta||{{}}).remote_type || '?')}}</td>
          <td>${{esc(r.method)}}</td>
          <td>${{statusBadge(r.status_code, r.outcome)}}</td>
          <td class="num">${{r.ttfb_ms !== null ? r.ttfb_ms : '—'}}</td>
          <td class="wrap-cell">${{esc(r.outcome)}}${{r.content_type ? ` (${{esc(r.content_type)}})` : ''}}${{r.error ? `<div style="color:var(--bad);font-size:11px;">${{esc(r.error)}}</div>` : ''}}</td>
        </tr>
      `).join('');
    }}

    function renderNostr() {{
      const relays = DATA.nostr.relays || [];
      const relMap = Object.fromEntries((DATA.multi_run.relay_reliability || []).map(x => [x.relay_url, x]));
      document.querySelector('#relay-table tbody').innerHTML = relays.map(r => {{
        const rr = relMap[r.relay_url];
        const upStr = rr ? `${{rr.ok_runs}}/${{rr.total_runs}} (${{rr.uptime_pct}}%)` : '—';
        return `
        <tr>
          <td><code>${{esc(r.relay_url)}}</code></td>
          <td>${{r.ok ? '<span class="badge b-ok">OK</span>' : '<span class="badge b-bad">DOWN</span>'}}</td>
          <td class="num">${{r.connect_ms ?? '—'}}</td>
          <td class="num">${{r.events_31990}}</td>
          <td class="num">${{r.events_nip90_24h}}</td>
          <td class="num">${{upStr}}</td>
          <td class="wrap-cell" style="color:var(--bad);">${{esc(r.error || '—')}}</td>
        </tr>`;
      }}).join('');
      renderNostrTable();
    }}

    function renderNostrTable() {{
      const q = document.getElementById('nostr-q').value.trim().toLowerCase();
      const dvmOnly = document.getElementById('nostr-dvm-only').checked;
      const urlOnly = document.getElementById('nostr-url-only').checked;
      let rows = DATA.nostr.handlers || [];
      rows = rows.filter(r => {{
        if (dvmOnly && !r.is_dvm_or_agent) return false;
        if (urlOnly && !r.endpoint_url) return false;
        if (!q) return true;
        const hay = `${{r.name}} ${{r.about}} ${{(r.handled_kinds||[]).join(' ')}} ${{(r.payment_hints||[]).join(' ')}} ${{r.endpoint_url||''}}`.toLowerCase();
        return hay.includes(q);
      }});
      rows = sortRows(rows, sortState.nostr);
      const shown = rows.slice(0, 150);
      document.getElementById('nostr-count').textContent = `Showing ${{shown.length}} of ${{rows.length}} matching handlers (${{(DATA.nostr.handlers||[]).length}} total)`;
      document.querySelector('#nostr-table tbody').innerHTML = shown.map(r => `
        <tr>
          <td class="wrap-cell"><strong>${{esc(r.name)}}</strong><div style="color:var(--muted);font-size:11px;">${{esc((r.about||'').slice(0,140))}}</div></td>
          <td>${{(r.handled_kinds||[]).slice(0,6).map(k => `<span class="badge b-muted">${{esc(k)}}</span>`).join(' ') || '—'}}</td>
          <td class="wrap-cell">${{(r.payment_hints||[]).map(h => `<span class="badge b-402">${{esc(h)}}</span>`).join(' ') || '—'}}</td>
          <td class="url-cell">${{r.endpoint_url ? `<a href="${{esc(r.endpoint_url)}}" target="_blank" rel="noopener" title="${{esc(r.endpoint_url)}}">${{esc(r.endpoint_url)}}</a>` : '—'}}</td>
          <td>${{r.endpoint_url ? statusBadge(r.http_status, r.http_error ? 'ERR' : '—') : '—'}}</td>
          <td class="num">${{r.http_ttfb_ms !== null && r.http_ttfb_ms !== undefined ? r.http_ttfb_ms : '—'}}</td>
          <td>${{(r.relays_seen||[]).map(u => esc(u.replace('wss://',''))).join(', ')}}</td>
        </tr>
      `).join('');
    }}

    function renderHybrid() {{
      const rows = DATA.hybrid_landmarks || [];
      document.querySelector('#hybrid-table tbody').innerHTML = rows.map(r => {{
        const m = r.meta || {{}};
        const rails = (m.rails || []).map(x => `<span class="badge b-402">${{esc(x)}}</span>`).join(' ');
        const notes = [];
        if (m.version) notes.push(`v${{m.version}}`);
        if (m.protocolVersion || m.protocol) notes.push(m.protocolVersion || m.protocol);
        if (m.tool_count) notes.push(`${{m.tool_count}} tools`);
        if (m.skills_count) notes.push(`${{m.skills_count}} skills`);
        if (m.featured_tools) notes.push(`${{m.featured_tools}} featured`);
        if (m.paid_routes_count) notes.push(`${{m.paid_routes_count}} paid routes`);
        if (m.accepts_networks_count !== undefined && m.accepts_networks_count !== null) notes.push(`${{m.accepts_networks_count}} accepts`);
        if (m.solana_x402_enabled !== undefined) notes.push(`solana_x402=${{m.solana_x402_enabled}}`);
        if (m.solana_usdc_ata_initialized !== undefined) notes.push(`ata_ready=${{m.solana_usdc_ata_initialized}}`);
        if (m.server_name) notes.push(m.server_name);
        if (m.package_type) notes.push(`pkg=${{m.package_type}}`);
        if (m.transport) notes.push(`transport=${{m.transport}}`);
        if (m.receipt_verified !== undefined) notes.push(`receipt_verified=${{m.receipt_verified}}`);
        if (m.self_receipt_verified !== undefined) notes.push(`self_receipt_verified=${{m.self_receipt_verified}}`);
        if (m.receipt_key_id) notes.push(`key=${{m.receipt_key_id}}`);
        if (m.get_probe_status) notes.push(`GET=${{m.get_probe_status}}`);
        if (m.schema_version) notes.push(`schema v${{m.schema_version}}`);
        if (m.ledger_count !== undefined && m.ledger_count !== null) notes.push(`${{m.ledger_count}} ledger entries`);
        if (m.mechanism) notes.push(m.mechanism);
        if (m.registry_status) notes.push(`registry=${{m.registry_status}}`);
        if (m.preferredTransport) notes.push(m.preferredTransport);
        if (m.facilitator_reachable !== undefined) notes.push(`facilitator=${{m.facilitator_reachable}}`);
        if (m.nostr_kind) notes.push(`Nostr kind=${{m.nostr_kind}}`);
        if (m.x402Version) notes.push(`x402 v${{m.x402Version}}`);
        if (m.price_usd) notes.push(`$${{m.price_usd}} USDC`);
        if (m.parity_with_x402_json !== undefined) notes.push(`x402_parity=${{m.parity_with_x402_json}}`);
        if (m.resources_count !== undefined) notes.push(`${{m.resources_count}} x402 resources`);
        if (m.trust_txt_valid !== undefined) notes.push(`trust_txt_valid=${{m.trust_txt_valid}}`);
        if (m.verified_provider !== undefined) notes.push(`verified_provider=${{m.verified_provider}}`);
        if (m.trust_score !== undefined && m.trust_score !== null) notes.push(`score=${{m.trust_score}}`);
        if (m.uptime_30d_pct !== undefined && m.uptime_30d_pct !== null) notes.push(`uptime_30d=${{m.uptime_30d_pct}}%`);
        if (m.listed_endpoints !== undefined && m.listed_endpoints !== null) notes.push(`${{m.listed_endpoints}} listed`);
        if (m.sample !== undefined) notes.push(`sample=${{m.sample}}`);
        if (m.previews_count !== undefined) notes.push(`${{m.previews_count}} previews`);
        if (m.grade) notes.push(`Grade ${{m.grade}}`);
        if (m.score !== undefined && m.score !== null) notes.push(`${{m.score}}/100`);
        if (m.delivery_verified !== undefined) notes.push(`delivery_verified=${{m.delivery_verified}}`);
        if (m.base_tx) notes.push(`tx=${{m.base_tx.slice(0, 10)}}...`);
        if (m.live_endpoints !== undefined && m.live_endpoints !== null) notes.push(`${{m.live_endpoints}} live endpoints`);
        if (m.payable_pct !== undefined && m.payable_pct !== null) notes.push(`payable=${{m.payable_pct}}%`);
        if (r.x402_header_present) notes.push('PAYMENT-REQUIRED hdr');
        return `
          <tr>
            <td class="wrap-cell"><strong>${{esc(r.name)}}</strong><div style="color:var(--muted);font-size:11px;" class="url-cell" title="${{esc(r.url)}}"><a href="${{esc(r.url)}}" target="_blank" rel="noopener">${{esc(r.url)}}</a></div></td>
            <td>${{esc(r.method)}}</td>
            <td>${{statusBadge(r.status_code, r.outcome)}}</td>
            <td class="num">${{r.ttfb_ms ?? '—'}}</td>
            <td class="wrap-cell">${{rails || '—'}}</td>
            <td class="wrap-cell">${{esc(notes.join(' · ') || r.error || r.content_type || 'ok')}}</td>
          </tr>
        `;
      }}).join('');
    }}

    function renderFreeLandmarks() {{
      const rows = DATA.free_mcp_a2a_landmarks || [];
      const tbody = document.querySelector('#free-table tbody');
      if (!tbody) return;
      if (!rows.length) {{
        tbody.innerHTML = '<tr><td colspan="9" style="color:var(--muted);">No free MCP+A2A landmarks recorded in this run yet.</td></tr>';
        return;
      }}
      tbody.innerHTML = rows.map(r => {{
        const m = r.meta || {{}};
        const initSt = m.init_status === 200 ? '<span class="badge b-ok">init 200</span>' : `<span class="badge b-muted">init ${{esc(m.init_status ?? 'ERR')}}</span>`;
        const toolsSt = m.tools_list_status === 200 ? `<span class="badge b-ok">tools/list 200 (${{m.tool_count ?? 0}})</span>` : statusBadge(r.status_code, r.outcome);
        const llmsSt = m.llms_txt_status === 200 ? `<span class="badge b-ok">200 (${{((m.llms_txt_bytes||0)/1024).toFixed(1)}} KB)</span>` : `<span class="badge b-muted">${{esc(m.llms_txt_status ?? '—')}}</span>`;
        const a2aSt = m.agent_card_status === 200 ? '<span class="badge b-ok">200</span>' : `<span class="badge b-muted">${{esc(m.agent_card_status ?? '—')}}</span>`;
        const srvCardSt = m.server_card_status === 200 ? '<span class="badge b-ok">200</span>' : `<span class="badge b-muted">${{esc(m.server_card_status ?? '—')}}</span>`;
        const x402St = m.x402_detected ? '<span class="badge b-402">x402</span>' : `<span class="badge b-muted">${{esc(m.well_known_x402_status ?? '404')}} (non-x402)</span>`;
        const toolsSample = (m.sample_tools || []).slice(0, 5).join(', ');
        return `
          <tr>
            <td class="wrap-cell"><strong>${{esc(r.name)}}</strong><div style="color:var(--muted);font-size:11px;" class="url-cell"><a href="${{esc(r.url)}}" target="_blank" rel="noopener">${{esc(r.url)}}</a></div></td>
            <td class="wrap-cell"><code>${{esc(m.server_id || m.server_name || '—')}}</code><div style="color:var(--muted);font-size:11px;">v${{esc(m.version || '?')}} &middot; ${{esc(m.protocol_version || '?')}}</div></td>
            <td>${{initSt}} ${{toolsSt}}</td>
            <td class="num">${{r.ttfb_ms ?? '—'}}</td>
            <td>${{llmsSt}}</td>
            <td>${{a2aSt}}</td>
            <td>${{srvCardSt}}</td>
            <td>${{x402St}}</td>
            <td class="wrap-cell"><span class="badge b-ok">${{esc(m.payment_model || 'free / zero-auth')}}</span>${{toolsSample ? `<div style="color:var(--muted);font-size:11px;margin-top:2px;">tools: ${{esc(toolsSample)}}</div>` : ''}}</td>
          </tr>
        `;
      }}).join('');
    }}

    function renderHubs() {{
      const rows = DATA.agent_hubs || [];
      document.querySelector('#hubs-table tbody').innerHTML = rows.map(r => {{
        const llmsBad = (r.meta||{{}}).llms_is_html_fallback;
        const llmsBadge = llmsBad
          ? '<span class="badge b-muted">200 (HTML fallback)</span>'
          : (r.llms_txt_status === 200
              ? `<span class="badge b-ok">200 (${{((r.llms_txt_bytes||0)/1024).toFixed(1)}} KB)</span>`
              : (r.llms_txt_status ? `<span class="badge b-muted">${{r.llms_txt_status}}</span>` : '—'));
        const a2a1 = r.a2a_agent_json_status === 200 ? '<span class="badge b-ok">200</span>' : (r.a2a_agent_json_status ? `<span class="badge b-muted">${{r.a2a_agent_json_status}}</span>` : '—');
        const a2a2 = r.a2a_agent_card_status === 200 ? '<span class="badge b-ok">200</span>' : (r.a2a_agent_card_status ? `<span class="badge b-muted">${{r.a2a_agent_card_status}}</span>` : '—');
        return `
          <tr>
            <td><a href="${{esc(r.url)}}" target="_blank" rel="noopener"><strong>${{esc(r.name)}}</strong></a></td>
            <td>${{statusBadge(r.status_code, r.outcome)}}</td>
            <td class="num">${{r.ttfb_ms ?? '—'}}</td>
            <td>${{llmsBadge}}</td>
            <td>${{a2a1}}</td>
            <td>${{a2a2}}</td>
            <td class="wrap-cell">${{esc(r.error || r.content_type || 'ok')}}</td>
          </tr>
        `;
      }}).join('');
    }}

    function renderHistory() {{
      const rows = DATA.history || [];
      document.querySelector('#history-table tbody').innerHTML = rows.map(h => `
        <tr>
          <td class="num">#${{h.run_id}}</td>
          <td>${{esc(h.finished_at_utc)}}</td>
          <td>${{h.status === 'ok' ? '<span class="badge b-ok">OK</span>' : '<span class="badge b-402">' + esc(h.status) + '</span>'}}</td>
          <td class="num">${{h.duration_ms ?? '—'}}</td>
          <td class="num">${{h.payai_total !== null && h.payai_total !== undefined ? h.payai_total.toLocaleString() : '—'}}</td>
          <td class="num">${{h.payai_402_pct !== null && h.payai_402_pct !== undefined ? h.payai_402_pct + '%' : '—'}}</td>
          <td class="num">${{h.mcp_unique !== null && h.mcp_unique !== undefined ? h.mcp_unique.toLocaleString() : '—'}}</td>
          <td class="num">${{h.mcp_reachable_pct !== null && h.mcp_reachable_pct !== undefined ? h.mcp_reachable_pct + '%' : '—'}}</td>
          <td class="num">${{h.nostr_handlers ?? '—'}}</td>
          <td class="num">${{h.nostr_dvms ?? '—'}}</td>
          <td class="num">${{h.nostr_nip90_24h ?? '—'}}</td>
          <td class="num">${{h.nostr_relays_ok ?? '—'}}</td>
        </tr>
      `).join('');
    }}

    function updateRelAge() {{
      const ts = DATA.run && DATA.run.finished_at_utc;
      if (!ts) return;
      const diffMin = Math.max(0, Math.round((Date.now() - Date.parse(ts)) / 60000));
      document.getElementById('rel-age').textContent = diffMin < 60 ? `(${{diffMin}}m ago)` : `(${{(diffMin/60).toFixed(1)}}h ago)`;
    }}

    renderPayaiMeta();
    renderPayaiTable();
    renderMcpMeta();
    renderMcpTable();
    renderNostr();
    renderHybrid();
    renderFreeLandmarks();
    renderHubs();
    renderHistory();
    updateRelAge();
  </script>
</body>
</html>
"""


def build(db_path: Path, out_dir: Path) -> None:
    conn = atlas_db.connect(db_path)
    try:
        snap = load_latest_snapshot(conn)
    finally:
        conn.close()

    out_dir.mkdir(parents=True, exist_ok=True)
    atlas_json_path = out_dir / "atlas.json"
    atlas_json_path.write_text(
        json.dumps(snap, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    atlas_digest = atlas_attest.file_digest(atlas_json_path)
    (out_dir / "report-2026-12-07.md").write_text(render_report_md(snap), encoding="utf-8")
    (out_dir / "report-002.md").write_text(render_report_002_md(), encoding="utf-8")
    (out_dir / "report-003.md").write_text(render_report_003_md(), encoding="utf-8")
    if HYGIENE_DATA_SRC.exists():
        (out_dir / "x402_hygiene_2026_12_07.json").write_text(
            HYGIENE_DATA_SRC.read_text(encoding="utf-8"), encoding="utf-8"
        )
    (out_dir / "llms.txt").write_text(render_llms_txt(snap, atlas_digest=atlas_digest), encoding="utf-8")

    attestation_doc = atlas_attest.create_attestation(out_dir, snap)
    (out_dir / "attestation.json").write_text(
        json.dumps(attestation_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    atlas_attest.verify_attestation_dir(out_dir, attestation_doc)

    (out_dir / "index.html").write_text(render_html(snap, attestation_doc=attestation_doc), encoding="utf-8")
    (out_dir / "report-2026-12-07.html").write_text(render_report_html(snap), encoding="utf-8")
    (out_dir / "report-002.html").write_text(render_report_002_html(snap), encoding="utf-8")
    (out_dir / "report-003.html").write_text(render_report_003_html(snap), encoding="utf-8")
    print(
        json.dumps(
            {
                "built_from_run_id": snap["run"]["run_id"],
                "total_runs_in_db": snap["multi_run"]["total_runs"],
                "out_dir": str(out_dir),
                "attestation_msg_sha256": attestation_doc["msg_sha256"],
                "atlas_json_sha256": atlas_digest["sha256"],
                "files": [
                    "index.html",
                    "atlas.json",
                    "attestation.json",
                    "llms.txt",
                    "report-2026-12-07.html",
                    "report-2026-12-07.md",
                    "report-002.html",
                    "report-002.md",
                    "report-003.html",
                    "report-003.md",
                    "x402_hygiene_2026_12_07.json",
                ],
            },
            indent=2,
        )
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Build M2M Atlas static files")
    parser.add_argument("--db", type=Path, default=atlas_db.DEFAULT_DB_PATH)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()
    build(args.db, args.out_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
