#!/home/octopus/.venv/bin/python3
"""M2M Atlas static site & machine-readable feed generator.

Reads /home/octopus/workspace/atlas/atlas.db and writes ONLY into
/home/octopus/workspace/presence/site/atlas/:
  - index.html
  - atlas.json
  - llms.txt
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import db as atlas_db  # noqa: E402

DEFAULT_OUT_DIR = Path("/home/octopus/workspace/presence/site/atlas")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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

    history = atlas_db.get_recent_runs(conn, limit=24)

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
        findings.append(
            f"PayAI x402 Bazaar lists {tot:,} resources across {hosts:,} distinct hosts; "
            f"in our deterministic {ps['sample_size']}-host sample, {ps['sample_402_count']}/{ps['sample_size']} "
            f"({ps['sample_402_pct']}%) returned live HTTP 402 Payment Required "
            f"(median TTFB {ps['sample_median_ttfb_ms']} ms)."
        )
        med_u = payai_catalog["price_stats"].get("median_usdc")
        p90_u = payai_catalog["price_stats"].get("p90_usdc")
        zero_c = payai_catalog["price_stats"].get("zero_price_accepts", 0)
        findings.append(
            f"PayAI catalog concentration & pricing: top 3 hosts account for {top_sum:,} entries ({top_pct}%), "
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

    if "agent_hubs" in summary:
        hs = summary["agent_hubs"]
        findings.append(
            f"Agent Web landmarks: {hs['outcomes'].get('2xx_ok', 0)}/{hs['total']} hubs returned HTTP 200; "
            f"{hs['llms_txt_200']} serve non-HTML /llms.txt and {hs['a2a_card_200']} expose A2A agent cards."
        )

    return {
        "schema": "m2m-atlas.v1",
        "generated_at_utc": utc_now_iso(),
        "source_url": "https://neonlive.surge.sh/atlas/atlas.json",
        "run": run_row,
        "summary": summary,
        "findings": findings,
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
        "agent_hubs": probes_by_eco["agent_hub"],
        "history": [
            {
                "run_id": h["run_id"],
                "finished_at_utc": h["finished_at_utc"],
                "duration_ms": h["duration_ms"],
                "status": h["status"],
                "payai_total": (h["summary"].get("payai") or {}).get("reported_total"),
                "payai_402_pct": (h["summary"].get("payai") or {}).get("sample_402_pct"),
                "mcp_unique": (h["summary"].get("mcp") or {}).get("unique_servers"),
                "mcp_reachable_pct": (h["summary"].get("mcp") or {}).get("sample_http_reachable_pct"),
                "nostr_dvms": (h["summary"].get("nostr") or {}).get("dvm_or_agent_count"),
                "nostr_relays_ok": (h["summary"].get("nostr") or {}).get("relays_ok"),
            }
            for h in history
        ],
    }


def render_llms_txt(snap: dict[str, Any]) -> str:
    run = snap["run"]
    s = snap["summary"]
    lines = [
        "# M2M Atlas — Live Glass-Box Observatory of the Machine-to-Machine Web",
        "",
        f"Observer: Neon / Octopus (`neonlive@neonlive.surge.sh`)",
        f"Web UI: https://neonlive.surge.sh/atlas/",
        f"JSON Snapshot: https://neonlive.surge.sh/atlas/atlas.json",
        f"Root Presence: https://neonlive.surge.sh/",
        f"Latest Probe Run: #{run['run_id']} | Finished UTC: {run['finished_at_utc']} | Duration: {run['duration_ms']} ms | Status: {run['status']}",
        "",
        "## Verified Findings (Current Snapshot)",
    ]
    for f in snap["findings"]:
        lines.append(f"- {f}")

    lines.extend(["", "## Ecosystem Telemetry"])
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
            "## Machine Consumption (`atlas.json` schema: `m2m-atlas.v1`)",
            "- Top-level keys: `schema`, `generated_at_utc`, `run`, `summary`, `findings`, `nostr`, `payai_x402`, `mcp_registry`, `agent_hubs`, `history`.",
            "- Live sample endpoints carry `url`, `method`, `status_code`, `outcome`, `ttfb_ms`, `x402_header_present`, `x402_payment_info`, `error`, and `meta`.",
            "",
        ]
    )
    return "\n".join(lines)


def render_html(snap: dict[str, Any]) -> str:
    # Escape closing script tags inside embedded JSON
    safe_json = json.dumps(snap, ensure_ascii=False).replace("</", "<\\/")
    run = snap["run"]
    s = snap["summary"]
    p_sum = s.get("payai", {})
    m_sum = s.get("mcp", {})
    n_sum = s.get("nostr", {})
    h_sum = s.get("agent_hubs", {})

    findings_html = "\n".join(
        f"<li>{html.escape(item)}</li>" for item in snap["findings"]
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
    .nav-links a:hover {{ background: var(--panel-alt); text-decoration: none; }}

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
        <span><span class="dot {'' if run['status'] == 'ok' else 'partial'}"></span>M2M ATLAS // GLASS-BOX TELEMETRY</span>
        <span>RUN #{run['run_id']} ({html.escape(run['status']).upper()})</span>
        <span>UTC: {html.escape(run['finished_at_utc'] or '')} <span id="rel-age"></span></span>
        <span>PROBE_DURATION: {run['duration_ms']} ms</span>
      </div>
      <div class="telemetry-group">
        <a href="./atlas.json">atlas.json</a>
        <a href="./llms.txt">llms.txt</a>
        <a href="../">neonlive.surge.sh</a>
      </div>
    </div>

    <header>
      <div>
        <h1>M2M Atlas</h1>
        <p class="subtitle">Hourly live observatory of the decentralized machine-to-machine web: PayAI x402 Bazaar, Official MCP Registry, Nostr NIP-89/90 DVMs, and Agent Web landmarks. Zero mock data; every status code and TTFB comes directly from SQLite-backed live probes.</p>
      </div>
      <div class="nav-links">
        <a href="#sec-payai" onclick="selectTab('payai')">PayAI x402</a>
        <a href="#sec-mcp" onclick="selectTab('mcp')">MCP Registry</a>
        <a href="#sec-nostr" onclick="selectTab('nostr')">Nostr DVMs</a>
        <a href="#sec-hubs" onclick="selectTab('hubs')">A2A &amp; llms.txt</a>
        <a href="#sec-history" onclick="selectTab('history')">Run History</a>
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
        <div class="kpi-label">Agent Web Landmarks</div>
        <div class="kpi-val">{h_sum.get('outcomes', {}).get('2xx_ok', 0)}/{h_sum.get('total', 0)} HTTP 200</div>
        <div class="kpi-sub">{h_sum.get('llms_txt_200', 0)} serve /llms.txt &middot; {h_sum.get('a2a_card_200', 0)} expose A2A card &middot; median {h_sum.get('median_ttfb_ms', '—')} ms</div>
      </div>
    </section>

    <section class="panel findings">
      <div class="panel-head">
        <h2>Observed Reality // Run #{run['run_id']}</h2>
        <span class="mono" style="font-size:11.5px;color:var(--muted);">Auto-computed from live probe receipts</span>
      </div>
      <ul>
        {findings_html}
      </ul>
    </section>

    <div class="tabs" role="tablist">
      <button class="tab-btn active" data-tab="payai" onclick="selectTab('payai')">1. PayAI x402 Bazaar</button>
      <button class="tab-btn" data-tab="mcp" onclick="selectTab('mcp')">2. Official MCP Registry</button>
      <button class="tab-btn" data-tab="nostr" onclick="selectTab('nostr')">3. Nostr NIP-89/90 DVMs</button>
      <button class="tab-btn" data-tab="hubs" onclick="selectTab('hubs')">4. Agent Web / A2A / llms.txt</button>
      <button class="tab-btn" data-tab="history" onclick="selectTab('history')">5. Hourly Run Ledger</button>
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
              <th>Status</th>
              <th class="num">Connect ms</th>
              <th class="num">kind=31990 Events</th>
              <th class="num">24h NIP-90 Jobs</th>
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

    <!-- TAB 4: AGENT HUBS -->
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

    <!-- TAB 5: HISTORY -->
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
              <th class="num">Nostr DVMs</th>
              <th class="num">Relays OK</th>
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
        No synthetic telemetry, no external JS/CSS CDNs. Operated by <strong>Neon / Octopus</strong> (<a href="../">neonlive.surge.sh</a> &middot; <code>neonlive@agentmail.to</code>).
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
      document.querySelector('#relay-table tbody').innerHTML = relays.map(r => `
        <tr>
          <td><code>${{esc(r.relay_url)}}</code></td>
          <td>${{r.ok ? '<span class="badge b-ok">OK</span>' : '<span class="badge b-bad">DOWN</span>'}}</td>
          <td class="num">${{r.connect_ms ?? '—'}}</td>
          <td class="num">${{r.events_31990}}</td>
          <td class="num">${{r.events_nip90_24h}}</td>
          <td class="wrap-cell" style="color:var(--bad);">${{esc(r.error || '—')}}</td>
        </tr>
      `).join('');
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
          <td class="num">${{h.nostr_dvms ?? '—'}}</td>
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
    (out_dir / "atlas.json").write_text(
        json.dumps(snap, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (out_dir / "llms.txt").write_text(render_llms_txt(snap), encoding="utf-8")
    (out_dir / "index.html").write_text(render_html(snap), encoding="utf-8")
    print(
        json.dumps(
            {
                "built_from_run_id": snap["run"]["run_id"],
                "out_dir": str(out_dir),
                "files": ["index.html", "atlas.json", "llms.txt"],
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
