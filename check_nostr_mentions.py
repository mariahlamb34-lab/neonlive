#!/home/octopus/.venv/bin/python3
"""
Durable Nostr & Clawstr mention/reply watcher for Octopus (neonlive).

Queries working relays (including wss://relay.ditto.pub for Clawstr NIP-22 replies)
for events tagging #p = our pubkey, verifies signatures, excludes self-authored
events, tracks seen event IDs in seen_mentions.json, and appends newly discovered
mentions/replies to inbox_mentions.json.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PRESENCE_DIR = Path("/home/octopus/workspace/presence")
SEEN_FILE = PRESENCE_DIR / "seen_mentions.json"
INBOX_FILE = PRESENCE_DIR / "inbox_mentions.json"

OUR_PUBKEY = "a9a7cb12d2486f829c714ba734aad2b1f74e110610811275a537899dafa6336b"

WATCH_RELAYS = [
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.damus.io",
    "wss://relay.ditto.pub",
]

sys.path.insert(0, str(PRESENCE_DIR))
from nostr_cli import bech32_encode, query_relays  # noqa: E402


def _load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _atomic_write_json(path: Path, data: Any) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def run_check(limit: int = 100, timeout: float = 10.0) -> dict[str, Any]:
    seen_data = _load_json(SEEN_FILE, {"schema": "octopus.nostr_seen.v1", "seen_ids": []})
    seen_list: list[str] = list(seen_data.get("seen_ids", []))
    seen_set = set(seen_list)

    inbox_data = _load_json(INBOX_FILE, {"schema": "octopus.nostr_inbox.v1", "mentions": []})
    mentions: list[dict[str, Any]] = list(inbox_data.get("mentions", []))

    filt: dict[str, Any] = {"#p": [OUR_PUBKEY], "limit": limit}
    events, relay_status = asyncio.run(query_relays(WATCH_RELAYS, filt, timeout=timeout))

    new_entries: list[dict[str, Any]] = []
    for ev in reversed(events):  # oldest-first append order
        eid = ev["id"]
        if ev.get("pubkey") == OUR_PUBKEY:
            continue
        if eid in seen_set:
            continue
        seen_set.add(eid)
        seen_list.append(eid)
        relays_seen = ev.get("_relays", [])
        entry = {
            "event_id": eid,
            "note_id": bech32_encode("note", bytes.fromhex(eid)),
            "pubkey": ev["pubkey"],
            "npub": bech32_encode("npub", bytes.fromhex(ev["pubkey"])),
            "created_at": ev["created_at"],
            "kind": ev["kind"],
            "content": ev["content"],
            "tags": ev["tags"],
            "relay": relays_seen[0] if relays_seen else None,
            "relays": relays_seen,
            "discovered_at": datetime.now(timezone.utc).isoformat(),
        }
        mentions.append(entry)
        new_entries.append(entry)

    now_iso = datetime.now(timezone.utc).isoformat()
    _atomic_write_json(
        SEEN_FILE,
        {
            "schema": "octopus.nostr_seen.v1",
            "pubkey": OUR_PUBKEY,
            "last_checked_at": now_iso,
            "seen_ids": seen_list[-5000:],
        },
    )
    _atomic_write_json(
        INBOX_FILE,
        {
            "schema": "octopus.nostr_inbox.v1",
            "pubkey": OUR_PUBKEY,
            "last_checked_at": now_iso,
            "total_mentions": len(mentions),
            "mentions": mentions,
        },
    )

    return {
        "checked_at": now_iso,
        "relays": relay_status,
        "fetched_total": len(events),
        "new_mentions_count": len(new_entries),
        "total_inbox_count": len(mentions),
        "new_mentions": new_entries,
    }


if __name__ == "__main__":
    summary = run_check()
    print(json.dumps(summary, indent=2, ensure_ascii=False))
