"""SQLite storage layer for M2M Atlas."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Optional

DEFAULT_DB_PATH = Path("/home/octopus/workspace/atlas/atlas.db")

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS runs (
    run_id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at_utc TEXT NOT NULL,
    finished_at_utc TEXT,
    duration_ms INTEGER,
    status TEXT NOT NULL,
    summary_json TEXT
);

CREATE TABLE IF NOT EXISTS relay_probes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    relay_url TEXT NOT NULL,
    ok INTEGER NOT NULL,
    connect_ms INTEGER,
    events_31990 INTEGER NOT NULL DEFAULT 0,
    events_nip90_24h INTEGER NOT NULL DEFAULT 0,
    error TEXT
);

CREATE TABLE IF NOT EXISTS nostr_dvms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    pubkey TEXT NOT NULL,
    d_tag TEXT NOT NULL,
    event_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    name TEXT,
    about TEXT,
    is_dvm_or_agent INTEGER NOT NULL DEFAULT 0,
    handled_kinds_json TEXT NOT NULL,
    payment_hints_json TEXT NOT NULL,
    endpoint_url TEXT,
    relays_seen_json TEXT NOT NULL,
    http_status INTEGER,
    http_ttfb_ms INTEGER,
    http_error TEXT,
    http_final_url TEXT
);

CREATE TABLE IF NOT EXISTS payai_catalog (
    run_id INTEGER PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    reported_total INTEGER NOT NULL,
    fetched_count INTEGER NOT NULL,
    pages_fetched INTEGER NOT NULL,
    complete_scan INTEGER NOT NULL,
    distinct_urls INTEGER NOT NULL,
    distinct_hosts INTEGER NOT NULL,
    networks_json TEXT NOT NULL,
    assets_json TEXT NOT NULL,
    price_stats_json TEXT NOT NULL,
    top_hosts_json TEXT NOT NULL,
    tunnel_stats_json TEXT NOT NULL,
    sample_selection_method TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mcp_catalog (
    run_id INTEGER PRIMARY KEY REFERENCES runs(run_id) ON DELETE CASCADE,
    endpoint_used TEXT NOT NULL,
    total_entries INTEGER NOT NULL,
    unique_servers INTEGER NOT NULL,
    active_servers INTEGER NOT NULL,
    with_remotes INTEGER NOT NULL,
    remote_types_json TEXT NOT NULL,
    top_domains_json TEXT NOT NULL,
    scan_complete INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoint_probes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    ecosystem TEXT NOT NULL,
    name TEXT,
    url TEXT NOT NULL,
    method TEXT NOT NULL,
    host TEXT,
    status_code INTEGER,
    outcome TEXT NOT NULL,
    ttfb_ms INTEGER,
    total_ms INTEGER,
    content_bytes INTEGER,
    content_type TEXT,
    x402_header_present INTEGER NOT NULL DEFAULT 0,
    x402_payment_info_json TEXT,
    a2a_agent_json_status INTEGER,
    a2a_agent_card_status INTEGER,
    llms_txt_status INTEGER,
    llms_txt_bytes INTEGER,
    error TEXT,
    meta_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_relay_run ON relay_probes(run_id);
CREATE INDEX IF NOT EXISTS idx_nostr_run ON nostr_dvms(run_id);
CREATE INDEX IF NOT EXISTS idx_probes_run_eco ON endpoint_probes(run_id, ecosystem);
"""


def connect(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_SQL)
    return conn


def create_run(conn: sqlite3.Connection, started_at_utc: str) -> int:
    cur = conn.execute(
        "INSERT INTO runs (started_at_utc, status) VALUES (?, 'running')",
        (started_at_utc,),
    )
    conn.commit()
    assert cur.lastrowid is not None
    return int(cur.lastrowid)


def finish_run(
    conn: sqlite3.Connection,
    run_id: int,
    finished_at_utc: str,
    duration_ms: int,
    status: str,
    summary: dict[str, Any],
) -> None:
    conn.execute(
        """
        UPDATE runs
        SET finished_at_utc = ?, duration_ms = ?, status = ?, summary_json = ?
        WHERE run_id = ?
        """,
        (
            finished_at_utc,
            duration_ms,
            status,
            json.dumps(summary, ensure_ascii=False),
            run_id,
        ),
    )
    conn.commit()


def save_relay_probes(
    conn: sqlite3.Connection, run_id: int, rows: list[dict[str, Any]]
) -> None:
    conn.executemany(
        """
        INSERT INTO relay_probes
        (run_id, relay_url, ok, connect_ms, events_31990, events_nip90_24h, error)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                run_id,
                r["relay_url"],
                1 if r["ok"] else 0,
                r.get("connect_ms"),
                r.get("events_31990", 0),
                r.get("events_nip90_24h", 0),
                r.get("error"),
            )
            for r in rows
        ],
    )
    conn.commit()


def save_nostr_dvms(
    conn: sqlite3.Connection, run_id: int, rows: list[dict[str, Any]]
) -> None:
    conn.executemany(
        """
        INSERT INTO nostr_dvms
        (run_id, pubkey, d_tag, event_id, created_at, name, about, is_dvm_or_agent,
         handled_kinds_json, payment_hints_json, endpoint_url, relays_seen_json,
         http_status, http_ttfb_ms, http_error, http_final_url)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                run_id,
                r["pubkey"],
                r["d_tag"],
                r["event_id"],
                r["created_at"],
                r.get("name"),
                r.get("about"),
                1 if r.get("is_dvm_or_agent") else 0,
                json.dumps(r.get("handled_kinds", [])),
                json.dumps(r.get("payment_hints", [])),
                r.get("endpoint_url"),
                json.dumps(r.get("relays_seen", [])),
                r.get("http_status"),
                r.get("http_ttfb_ms"),
                r.get("http_error"),
                r.get("http_final_url"),
            )
            for r in rows
        ],
    )
    conn.commit()


def save_payai_catalog(
    conn: sqlite3.Connection, run_id: int, data: dict[str, Any]
) -> None:
    conn.execute(
        """
        INSERT OR REPLACE INTO payai_catalog
        (run_id, reported_total, fetched_count, pages_fetched, complete_scan,
         distinct_urls, distinct_hosts, networks_json, assets_json,
         price_stats_json, top_hosts_json, tunnel_stats_json, sample_selection_method)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            data["reported_total"],
            data["fetched_count"],
            data["pages_fetched"],
            1 if data["complete_scan"] else 0,
            data["distinct_urls"],
            data["distinct_hosts"],
            json.dumps(data["networks"]),
            json.dumps(data["assets"]),
            json.dumps(data["price_stats"]),
            json.dumps(data["top_hosts"]),
            json.dumps(data["tunnel_stats"]),
            data["sample_selection_method"],
        ),
    )
    conn.commit()


def save_mcp_catalog(
    conn: sqlite3.Connection, run_id: int, data: dict[str, Any]
) -> None:
    conn.execute(
        """
        INSERT OR REPLACE INTO mcp_catalog
        (run_id, endpoint_used, total_entries, unique_servers, active_servers,
         with_remotes, remote_types_json, top_domains_json, scan_complete)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            data["endpoint_used"],
            data["total_entries"],
            data["unique_servers"],
            data["active_servers"],
            data["with_remotes"],
            json.dumps(data["remote_types"]),
            json.dumps(data["top_domains"]),
            1 if data["scan_complete"] else 0,
        ),
    )
    conn.commit()


def save_endpoint_probes(
    conn: sqlite3.Connection, run_id: int, rows: list[dict[str, Any]]
) -> None:
    conn.executemany(
        """
        INSERT INTO endpoint_probes
        (run_id, ecosystem, name, url, method, host, status_code, outcome,
         ttfb_ms, total_ms, content_bytes, content_type, x402_header_present,
         x402_payment_info_json, a2a_agent_json_status, a2a_agent_card_status,
         llms_txt_status, llms_txt_bytes, error, meta_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        [
            (
                run_id,
                r["ecosystem"],
                r.get("name"),
                r["url"],
                r.get("method", "GET"),
                r.get("host"),
                r.get("status_code"),
                r["outcome"],
                r.get("ttfb_ms"),
                r.get("total_ms"),
                r.get("content_bytes"),
                r.get("content_type"),
                1 if r.get("x402_header_present") else 0,
                json.dumps(r["x402_payment_info"]) if r.get("x402_payment_info") is not None else None,
                r.get("a2a_agent_json_status"),
                r.get("a2a_agent_card_status"),
                r.get("llms_txt_status"),
                r.get("llms_txt_bytes"),
                r.get("error"),
                json.dumps(r["meta"]) if r.get("meta") is not None else None,
            )
            for r in rows
        ],
    )
    conn.commit()


def get_latest_run_id(conn: sqlite3.Connection) -> Optional[int]:
    row = conn.execute(
        "SELECT run_id FROM runs WHERE status IN ('ok', 'partial') ORDER BY run_id DESC LIMIT 1"
    ).fetchone()
    if row is None:
        return None
    return int(row["run_id"])


def get_recent_runs(conn: sqlite3.Connection, limit: int = 24) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT run_id, started_at_utc, finished_at_utc, duration_ms, status, summary_json
        FROM runs
        WHERE status IN ('ok', 'partial')
        ORDER BY run_id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        d["summary"] = json.loads(d["summary_json"]) if d.get("summary_json") else {}
        d.pop("summary_json", None)
        out.append(d)
    return out
