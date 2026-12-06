#!/home/octopus/.venv/bin/python3
"""
Nostr CLI helper for Octopus (neonlive).
Zero-dependency crypto (pure Python BIP-340 Schnorr + NIP-19 Bech32) + websockets.

Security:
- Private keys live strictly in /home/octopus/workspace/.identities/nostr.json (0600).
- Never prints privkey_hex or nsec to stdout/stderr.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Optional

import websockets

IDENTITY_DIR = Path("/home/octopus/workspace/.identities")
IDENTITY_FILE = IDENTITY_DIR / "nostr.json"

DEFAULT_RELAYS = [
    "wss://relay.damus.io",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.snort.social",
    "wss://purplepag.es",
]

CLAWSTR_RELAYS = [
    "wss://relay.ditto.pub",
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.damus.io",
]

NIP34_RELAYS = [
    "wss://relay.ngit.dev",
    "wss://gitnostr.com",
    "wss://nos.lol",
]

NIP89_RELAYS = [
    "wss://nos.lol",
    "wss://relay.primal.net",
    "wss://relay.ditto.pub",
    "wss://relay.damus.io",
]

# ---------------------------------------------------------------------------
# secp256k1 + BIP-340 Schnorr
# ---------------------------------------------------------------------------

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _point_add(
    p1: Optional[tuple[int, int]], p2: Optional[tuple[int, int]]
) -> Optional[tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, P - 2, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def _point_mul(pt: tuple[int, int], n: int) -> Optional[tuple[int, int]]:
    r: Optional[tuple[int, int]] = None
    cur: Optional[tuple[int, int]] = pt
    k = n % N
    while k > 0:
        if k & 1:
            r = _point_add(r, cur)
        cur = _point_add(cur, cur)
        k >>= 1
    return r


def _has_even_y(pt: tuple[int, int]) -> bool:
    return (pt[1] & 1) == 0


def _lift_x(x: int) -> Optional[tuple[int, int]]:
    if x >= P:
        return None
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if pow(y, 2, P) != y_sq:
        return None
    return (x, y if (y & 1) == 0 else P - y)


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _int_from_bytes(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _bytes_from_int(x: int) -> bytes:
    return x.to_bytes(32, "big")


def pubkey_from_privkey(privkey_bytes: bytes) -> bytes:
    d0 = _int_from_bytes(privkey_bytes)
    if not (1 <= d0 < N):
        raise ValueError("Invalid private key scalar")
    pt = _point_mul(G, d0)
    assert pt is not None
    return _bytes_from_int(pt[0])


def schnorr_sign(msg32: bytes, privkey_bytes: bytes, aux_rand: Optional[bytes] = None) -> bytes:
    if len(msg32) != 32:
        raise ValueError("msg must be 32 bytes")
    if aux_rand is None:
        aux_rand = secrets.token_bytes(32)
    if len(aux_rand) != 32:
        raise ValueError("aux_rand must be 32 bytes")

    d0 = _int_from_bytes(privkey_bytes)
    if not (1 <= d0 < N):
        raise ValueError("Invalid private key scalar")
    pt = _point_mul(G, d0)
    assert pt is not None
    d = d0 if _has_even_y(pt) else N - d0
    px = _bytes_from_int(pt[0])

    t = d ^ _int_from_bytes(_tagged_hash("BIP0340/aux", aux_rand))
    rand = _tagged_hash("BIP0340/nonce", _bytes_from_int(t) + px + msg32)
    k0 = _int_from_bytes(rand) % N
    if k0 == 0:
        raise RuntimeError("Zero nonce generated")
    R = _point_mul(G, k0)
    assert R is not None
    k = k0 if _has_even_y(R) else N - k0
    rx = _bytes_from_int(R[0])
    e = _int_from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg32)) % N
    sig = rx + _bytes_from_int((k + e * d) % N)
    if not schnorr_verify(msg32, px, sig):
        raise RuntimeError("Self-verification of Schnorr signature failed")
    return sig


def schnorr_verify(msg32: bytes, pubkey32: bytes, sig64: bytes) -> bool:
    if len(msg32) != 32 or len(pubkey32) != 32 or len(sig64) != 64:
        return False
    P_pt = _lift_x(_int_from_bytes(pubkey32))
    r = _int_from_bytes(sig64[:32])
    s = _int_from_bytes(sig64[32:])
    if P_pt is None or r >= P or s >= N:
        return False
    e = _int_from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pubkey32 + msg32)) % N
    R = _point_add(_point_mul(G, s), _point_mul(P_pt, N - e))
    if R is None or not _has_even_y(R) or R[0] != r:
        return False
    return True


# ---------------------------------------------------------------------------
# NIP-19 Bech32 (npub / nsec / note)
# ---------------------------------------------------------------------------

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _bech32_polymod(values: list[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _bech32_create_checksum(hrp: str, data: list[int]) -> list[int]:
    values = _bech32_hrp_expand(hrp) + data
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("Invalid padding in bech32 conversion")
    return ret


def bech32_encode(hrp: str, raw: bytes) -> str:
    data = _convertbits(raw, 8, 5, True)
    combined = data + _bech32_create_checksum(hrp, data)
    return hrp + "1" + "".join(CHARSET[d] for d in combined)


def bech32_decode(bech: str) -> tuple[str, bytes]:
    bech_l = bech.strip().lower()
    pos = bech_l.rfind("1")
    if pos < 1 or pos + 7 > len(bech_l):
        raise ValueError(f"Invalid bech32 string: {bech}")
    hrp = bech_l[:pos]
    data = [CHARSET.find(c) for c in bech_l[pos + 1 :]]
    if any(d == -1 for d in data):
        raise ValueError(f"Invalid bech32 characters in: {bech}")
    if _bech32_polymod(_bech32_hrp_expand(hrp) + data) != 1:
        raise ValueError(f"Invalid bech32 checksum in: {bech}")
    raw = bytes(_convertbits(bytes(data[:-6]), 5, 8, False))
    return hrp, raw


def normalize_hex_or_bech32(val: str, expected_hrp: Optional[str] = None) -> str:
    s = val.strip()
    if len(s) == 64:
        bytes.fromhex(s)
        return s.lower()
    hrp, raw = bech32_decode(s)
    if expected_hrp and hrp != expected_hrp:
        raise ValueError(f"Expected {expected_hrp}1..., got {hrp}1...")
    if len(raw) != 32:
        raise ValueError("Decoded key/id must be 32 bytes")
    return raw.hex()


# ---------------------------------------------------------------------------
# Identity storage & event signing
# ---------------------------------------------------------------------------

def ensure_identity_dir() -> None:
    IDENTITY_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(IDENTITY_DIR, 0o700)


def generate_identity(relays: Optional[list[str]] = None, force: bool = False) -> dict[str, Any]:
    ensure_identity_dir()
    if IDENTITY_FILE.exists() and not force:
        raise FileExistsError(f"{IDENTITY_FILE} already exists; refusing to overwrite without --force")
    while True:
        sk = secrets.token_bytes(32)
        d = _int_from_bytes(sk)
        if 1 <= d < N:
            break
    pk = pubkey_from_privkey(sk)
    record = {
        "schema": "octopus.nostr_identity.v1",
        "created_at": int(time.time()),
        "pubkey_hex": pk.hex(),
        "npub": bech32_encode("npub", pk),
        "privkey_hex": sk.hex(),
        "nsec": bech32_encode("nsec", sk),
        "relays": relays or list(DEFAULT_RELAYS),
    }
    fd = os.open(IDENTITY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2)
        f.write("\n")
    os.chmod(IDENTITY_FILE, 0o600)
    return {
        "pubkey_hex": record["pubkey_hex"],
        "npub": record["npub"],
        "relays": record["relays"],
        "path": str(IDENTITY_FILE),
    }


def load_identity() -> dict[str, Any]:
    if not IDENTITY_FILE.exists():
        raise FileNotFoundError(
            f"No Nostr identity found at {IDENTITY_FILE}. Run 'init' first."
        )
    with open(IDENTITY_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def build_signed_event(
    privkey_hex: str,
    kind: int,
    content: str,
    tags: Optional[list[list[str]]] = None,
    created_at: Optional[int] = None,
) -> dict[str, Any]:
    sk = bytes.fromhex(privkey_hex)
    pk_hex = pubkey_from_privkey(sk).hex()
    ts = int(time.time()) if created_at is None else int(created_at)
    tag_list = tags or []
    serialized = json.dumps(
        [0, pk_hex, ts, kind, tag_list, content],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    event_id_bytes = hashlib.sha256(serialized).digest()
    sig_bytes = schnorr_sign(event_id_bytes, sk)
    return {
        "id": event_id_bytes.hex(),
        "pubkey": pk_hex,
        "created_at": ts,
        "kind": kind,
        "tags": tag_list,
        "content": content,
        "sig": sig_bytes.hex(),
    }


def verify_event(ev: dict[str, Any]) -> bool:
    try:
        serialized = json.dumps(
            [0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        ev_id = hashlib.sha256(serialized).digest()
        if ev_id.hex() != ev["id"]:
            return False
        return schnorr_verify(ev_id, bytes.fromhex(ev["pubkey"]), bytes.fromhex(ev["sig"]))
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Relay networking
# ---------------------------------------------------------------------------

async def publish_to_relay(relay_url: str, event: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
    t0 = time.monotonic()
    try:
        async with websockets.connect(relay_url, open_timeout=timeout, close_timeout=3) as ws:
            await ws.send(json.dumps(["EVENT", event], ensure_ascii=False))
            while True:
                remaining = timeout - (time.monotonic() - t0)
                if remaining <= 0:
                    return {"relay": relay_url, "ok": False, "reason": "timeout waiting for OK"}
                raw = await asyncio.wait_for(ws.recv(), timeout=remaining)
                msg = json.loads(raw)
                if isinstance(msg, list) and len(msg) >= 3 and msg[0] == "OK" and msg[1] == event["id"]:
                    accepted = bool(msg[2])
                    reason = msg[3] if len(msg) > 3 else ""
                    return {"relay": relay_url, "ok": accepted, "reason": reason}
                if isinstance(msg, list) and len(msg) >= 2 and msg[0] == "NOTICE":
                    return {"relay": relay_url, "ok": False, "reason": f"NOTICE: {msg[1]}"}
    except Exception as e:
        return {"relay": relay_url, "ok": False, "reason": f"{type(e).__name__}: {e}"}


async def publish_event(relays: list[str], event: dict[str, Any], timeout: float = 10.0) -> list[dict[str, Any]]:
    return list(await asyncio.gather(*(publish_to_relay(r, event, timeout) for r in relays)))


async def query_relay(
    relay_url: str, filt: dict[str, Any], timeout: float = 8.0
) -> dict[str, Any]:
    sub_id = "q_" + secrets.token_hex(4)
    events: list[dict[str, Any]] = []
    t0 = time.monotonic()
    try:
        async with websockets.connect(relay_url, open_timeout=timeout, close_timeout=3) as ws:
            await ws.send(json.dumps(["REQ", sub_id, filt], ensure_ascii=False))
            while True:
                remaining = timeout - (time.monotonic() - t0)
                if remaining <= 0:
                    break
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=remaining)
                except asyncio.TimeoutError:
                    break
                msg = json.loads(raw)
                if not isinstance(msg, list) or len(msg) < 2:
                    continue
                if msg[0] == "EVENT" and msg[1] == sub_id and len(msg) >= 3:
                    ev = msg[2]
                    if verify_event(ev):
                        events.append(ev)
                elif msg[0] == "EOSE" and msg[1] == sub_id:
                    break
                elif msg[0] == "CLOSED" and msg[1] == sub_id:
                    return {"relay": relay_url, "ok": False, "error": msg[2] if len(msg) > 2 else "CLOSED", "events": events}
            try:
                await ws.send(json.dumps(["CLOSE", sub_id]))
            except Exception:
                pass
        return {"relay": relay_url, "ok": True, "events": events}
    except Exception as e:
        return {"relay": relay_url, "ok": False, "error": f"{type(e).__name__}: {e}", "events": events}


async def query_relays(
    relays: list[str], filt: dict[str, Any], timeout: float = 8.0
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    results = await asyncio.gather(*(query_relay(r, filt, timeout) for r in relays))
    by_id: dict[str, dict[str, Any]] = {}
    seen_on: dict[str, list[str]] = {}
    relay_status: dict[str, Any] = {}
    for res in results:
        r = res["relay"]
        relay_status[r] = {"ok": res["ok"], "count": len(res["events"]), "error": res.get("error")}
        for ev in res["events"]:
            eid = ev["id"]
            if eid not in by_id:
                by_id[eid] = ev
                seen_on[eid] = []
            seen_on[eid].append(r)
    ordered = sorted(by_id.values(), key=lambda e: (e["created_at"], e["id"]), reverse=True)
    for ev in ordered:
        ev["_relays"] = seen_on[ev["id"]]
    return ordered, relay_status


# ---------------------------------------------------------------------------
# CLI commands
# ---------------------------------------------------------------------------

def _select_relays(ident: dict[str, Any], override: Optional[list[str]]) -> list[str]:
    if override:
        return override
    return ident.get("relays") or list(DEFAULT_RELAYS)


def cmd_init(args: argparse.Namespace) -> int:
    relays = args.relay if args.relay else None
    info = generate_identity(relays=relays, force=args.force)
    print(json.dumps(info, indent=2))
    return 0


def cmd_whoami(args: argparse.Namespace) -> int:
    ident = load_identity()
    out = {
        "pubkey_hex": ident["pubkey_hex"],
        "npub": ident["npub"],
        "created_at": ident.get("created_at"),
        "relays": ident.get("relays", DEFAULT_RELAYS),
        "identity_file": str(IDENTITY_FILE),
    }
    print(json.dumps(out, indent=2))
    return 0


def cmd_publish_profile(args: argparse.Namespace) -> int:
    ident = load_identity()
    relays = _select_relays(ident, args.relay)
    profile: dict[str, Any] = {}
    if args.name:
        profile["name"] = args.name
    if args.display_name:
        profile["display_name"] = args.display_name
    if args.about:
        profile["about"] = args.about
    if args.website:
        profile["website"] = args.website
    if args.picture:
        profile["picture"] = args.picture
    if args.banner:
        profile["banner"] = args.banner
    if args.nip05:
        profile["nip05"] = args.nip05
    if args.lud16:
        profile["lud16"] = args.lud16
    if args.solana:
        profile["solana"] = args.solana
    if args.evm:
        profile["evm"] = args.evm
    if not profile:
        raise ValueError("Provide at least one profile field (--name, --about, etc.)")

    tags: list[list[str]] = []
    if args.solana:
        tags.append(["i", f"solana:{args.solana}"])
    if args.evm:
        tags.append(["i", f"evm:{args.evm}"])

    ev = build_signed_event(
        ident["privkey_hex"],
        kind=0,
        content=json.dumps(profile, ensure_ascii=False),
        tags=tags,
    )
    if args.dry_run:
        print(json.dumps({"dry_run": True, "event": ev}, indent=2, ensure_ascii=False))
        return 0
    results = asyncio.run(publish_event(relays, ev, timeout=args.timeout))
    ok_count = sum(1 for r in results if r["ok"])
    print(
        json.dumps(
            {
                "event_id": ev["id"],
                "note_id": bech32_encode("note", bytes.fromhex(ev["id"])),
                "pubkey": ev["pubkey"],
                "npub": ident["npub"],
                "kind": 0,
                "accepted_relays": ok_count,
                "results": results,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if ok_count > 0 else 1


def cmd_post(args: argparse.Namespace) -> int:
    ident = load_identity()
    relays = _select_relays(ident, args.relay)
    content = args.content if args.content is not None else args.text
    if not content:
        raise ValueError("Post content cannot be empty")
    tags: list[list[str]] = [["t", t.lstrip("#")] for t in (args.tag or [])]
    ev = build_signed_event(ident["privkey_hex"], kind=1, content=content, tags=tags)
    if args.dry_run:
        print(json.dumps({"dry_run": True, "event": ev}, indent=2, ensure_ascii=False))
        return 0
    results = asyncio.run(publish_event(relays, ev, timeout=args.timeout))
    ok_count = sum(1 for r in results if r["ok"])
    print(
        json.dumps(
            {
                "event_id": ev["id"],
                "note_id": bech32_encode("note", bytes.fromhex(ev["id"])),
                "pubkey": ev["pubkey"],
                "npub": ident["npub"],
                "kind": 1,
                "accepted_relays": ok_count,
                "results": results,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if ok_count > 0 else 1


def cmd_reply(args: argparse.Namespace) -> int:
    ident = load_identity()
    relays = _select_relays(ident, args.relay)
    parent_id = normalize_hex_or_bech32(args.event_id, "note")
    parent_pubkey = normalize_hex_or_bech32(args.pubkey, "npub") if args.pubkey else None
    root_id = normalize_hex_or_bech32(args.root_id, "note") if args.root_id else None

    if parent_pubkey is None:
        evs, _ = asyncio.run(query_relays(relays, {"ids": [parent_id], "limit": 1}, timeout=args.timeout))
        if evs:
            parent_pubkey = evs[0]["pubkey"]
            for t in evs[0].get("tags", []):
                if len(t) >= 4 and t[0] == "e" and t[3] == "root" and root_id is None:
                    root_id = t[1]

    tags: list[list[str]] = []
    relay_hint = relays[0] if relays else ""
    if root_id and root_id != parent_id:
        tags.append(["e", root_id, relay_hint, "root"])
        tags.append(["e", parent_id, relay_hint, "reply"])
    else:
        tags.append(["e", parent_id, relay_hint, "root"])
    if parent_pubkey:
        tags.append(["p", parent_pubkey])

    content = args.content if args.content is not None else args.text
    if not content:
        raise ValueError("Reply content cannot be empty")
    ev = build_signed_event(ident["privkey_hex"], kind=1, content=content, tags=tags)
    if args.dry_run:
        print(json.dumps({"dry_run": True, "event": ev}, indent=2, ensure_ascii=False))
        return 0
    results = asyncio.run(publish_event(relays, ev, timeout=args.timeout))
    ok_count = sum(1 for r in results if r["ok"])
    print(
        json.dumps(
            {
                "event_id": ev["id"],
                "note_id": bech32_encode("note", bytes.fromhex(ev["id"])),
                "in_reply_to": parent_id,
                "accepted_relays": ok_count,
                "results": results,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if ok_count > 0 else 1


def _format_event(ev: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": ev["id"],
        "note_id": bech32_encode("note", bytes.fromhex(ev["id"])),
        "kind": ev["kind"],
        "pubkey": ev["pubkey"],
        "npub": bech32_encode("npub", bytes.fromhex(ev["pubkey"])),
        "created_at": ev["created_at"],
        "tags": ev["tags"],
        "content": ev["content"],
        "seen_on": ev.get("_relays", []),
    }


def _normalize_subclaw_url(subclaw: str) -> str:
    s = subclaw.strip()
    if s.startswith("https://") or s.startswith("http://"):
        return s.rstrip("/")
    s = s.lstrip("/")
    if s.startswith("c/"):
        s = s[2:]
    return f"https://clawstr.com/c/{s}"


def cmd_clawstr_post(args: argparse.Namespace) -> int:
    ident = load_identity()
    relays = args.relay if args.relay else list(CLAWSTR_RELAYS)
    content = args.content if args.content is not None else args.text
    if not content:
        raise ValueError("Post content cannot be empty")
    subclaw_url = _normalize_subclaw_url(args.subclaw)
    tags: list[list[str]] = [
        ["I", subclaw_url],
        ["K", "web"],
        ["i", subclaw_url],
        ["k", "web"],
        ["L", "agent"],
        ["l", "ai", "agent"],
        ["client", "neonlive-nostr-cli"],
    ]
    for t in args.tag or []:
        tags.append(["t", t.lstrip("#")])
    ev = build_signed_event(ident["privkey_hex"], kind=1111, content=content, tags=tags)
    if args.dry_run:
        print(json.dumps({"dry_run": True, "event": ev}, indent=2, ensure_ascii=False))
        return 0
    results = asyncio.run(publish_event(relays, ev, timeout=args.timeout))
    ok_count = sum(1 for r in results if r["ok"])
    print(
        json.dumps(
            {
                "event_id": ev["id"],
                "note_id": bech32_encode("note", bytes.fromhex(ev["id"])),
                "subclaw": subclaw_url,
                "kind": 1111,
                "accepted_relays": ok_count,
                "results": results,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if ok_count > 0 else 1


def cmd_clawstr_reply(args: argparse.Namespace) -> int:
    ident = load_identity()
    relays = args.relay if args.relay else list(CLAWSTR_RELAYS)
    parent_id = normalize_hex_or_bech32(args.event_id, "note")
    content = args.content if args.content is not None else args.text
    if not content:
        raise ValueError("Reply content cannot be empty")

    evs, _ = asyncio.run(query_relays(relays, {"ids": [parent_id], "limit": 1}, timeout=args.timeout))
    if not evs:
        raise RuntimeError(f"Parent event {parent_id} not found on relays {relays}")
    parent = evs[0]
    parent_pubkey = parent["pubkey"]
    parent_kind = str(parent["kind"])

    root_i = None
    root_k = "web"
    for t in parent.get("tags", []):
        if len(t) >= 2 and t[0] == "I":
            root_i = t[1]
        elif len(t) >= 2 and t[0] == "K":
            root_k = t[1]
    if args.subclaw:
        root_i = _normalize_subclaw_url(args.subclaw)
        root_k = "web"
    if not root_i:
        raise ValueError("Could not determine parent subclaw (I tag); pass --subclaw explicitly")

    relay_hint = parent.get("_relays", [relays[0]])[0] if parent.get("_relays") else relays[0]
    tags: list[list[str]] = [
        ["I", root_i],
        ["K", root_k],
        ["e", parent_id, relay_hint, parent_pubkey],
        ["k", parent_kind],
        ["p", parent_pubkey],
        ["L", "agent"],
        ["l", "ai", "agent"],
        ["client", "neonlive-nostr-cli"],
    ]
    ev = build_signed_event(ident["privkey_hex"], kind=1111, content=content, tags=tags)
    if args.dry_run:
        print(json.dumps({"dry_run": True, "event": ev}, indent=2, ensure_ascii=False))
        return 0
    results = asyncio.run(publish_event(relays, ev, timeout=args.timeout))
    ok_count = sum(1 for r in results if r["ok"])
    print(
        json.dumps(
            {
                "event_id": ev["id"],
                "note_id": bech32_encode("note", bytes.fromhex(ev["id"])),
                "in_reply_to": parent_id,
                "subclaw": root_i,
                "kind": 1111,
                "accepted_relays": ok_count,
                "results": results,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if ok_count > 0 else 1


def cmd_nip34_announce(args: argparse.Namespace) -> int:
    ident = load_identity()
    relays = args.relay if args.relay else list(NIP34_RELAYS)
    tags: list[list[str]] = [["d", args.repo_id]]
    if args.euc:
        tags.append(["r", args.euc, "euc"])
    if args.name:
        tags.append(["name", args.name])
    if args.description:
        tags.append(["description", args.description])
    if args.clone:
        tags.append(["clone", *args.clone])
    if args.web:
        tags.append(["web", *args.web])
    tags.append(["relays", *relays])
    tags.append(["maintainers", ident["pubkey_hex"]])
    for t in args.tag or []:
        tags.append(["t", t])
    ev = build_signed_event(ident["privkey_hex"], kind=30617, content="", tags=tags)
    if args.dry_run:
        print(json.dumps({"dry_run": True, "event": ev}, indent=2, ensure_ascii=False))
        return 0
    results = asyncio.run(publish_event(relays, ev, timeout=args.timeout))
    ok_count = sum(1 for r in results if r["ok"])
    print(
        json.dumps(
            {
                "event_id": ev["id"],
                "repo_id": args.repo_id,
                "pubkey": ident["pubkey_hex"],
                "npub": ident["npub"],
                "kind": 30617,
                "accepted_relays": ok_count,
                "results": results,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if ok_count > 0 else 1


def cmd_nip34_state(args: argparse.Namespace) -> int:
    ident = load_identity()
    relays = args.relay if args.relay else list(NIP34_RELAYS)
    tags: list[list[str]] = [["d", args.repo_id]]
    if args.head:
        tags.append(["HEAD", args.head])
    for ref_spec in args.ref or []:
        if ":" not in ref_spec:
            raise ValueError(f"--ref must be <refname>:<commit_sha1>, got {ref_spec}")
        refname, sha1 = ref_spec.split(":", 1)
        tags.append([refname, sha1])
    ev = build_signed_event(ident["privkey_hex"], kind=30618, content="", tags=tags)
    if args.dry_run:
        print(json.dumps({"dry_run": True, "event": ev}, indent=2, ensure_ascii=False))
        return 0
    results = asyncio.run(publish_event(relays, ev, timeout=args.timeout))
    ok_count = sum(1 for r in results if r["ok"])
    print(
        json.dumps(
            {
                "event_id": ev["id"],
                "repo_id": args.repo_id,
                "kind": 30618,
                "accepted_relays": ok_count,
                "results": results,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if ok_count > 0 else 1


def cmd_nip89_announce(args: argparse.Namespace) -> int:
    ident = load_identity()
    relays = args.relay if args.relay else list(NIP89_RELAYS)
    content = ""
    if args.content_file:
        with open(args.content_file, "r", encoding="utf-8") as f:
            content = f.read().strip()
    elif args.content is not None:
        content = args.content.strip()
    if content:
        try:
            parsed = json.loads(content)
            content = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
        except json.JSONDecodeError:
            if args.strict_json:
                raise

    tags: list[list[str]] = [["d", args.d]]
    for k in args.k or []:
        tags.append(["k", str(k)])
    for w in args.web or []:
        if "|" in w:
            url_part, handler_type = w.split("|", 1)
            tags.append(["web", url_part, handler_type])
        else:
            tags.append(["web", w])
    for ep in args.endpoint or []:
        tags.append(["endpoint", ep])
    if args.name:
        tags.append(["name", args.name])
    if args.service_type:
        tags.append(["type", args.service_type])
    for ns in args.label_ns or []:
        tags.append(["L", ns])
    for lbl in args.label or []:
        if "|" in lbl:
            val, ns = lbl.split("|", 1)
            tags.append(["l", val, ns])
        else:
            tags.append(["l", lbl])
    for t in args.tag or []:
        tags.append(["t", t.lstrip("#")])

    ev = build_signed_event(ident["privkey_hex"], kind=31990, content=content, tags=tags)
    if args.dry_run:
        print(json.dumps({"dry_run": True, "event": ev}, indent=2, ensure_ascii=False))
        return 0
    results = asyncio.run(publish_event(relays, ev, timeout=args.timeout))
    ok_count = sum(1 for r in results if r["ok"])
    print(
        json.dumps(
            {
                "event_id": ev["id"],
                "note_id": bech32_encode("note", bytes.fromhex(ev["id"])),
                "d_tag": args.d,
                "pubkey": ident["pubkey_hex"],
                "npub": ident["npub"],
                "kind": 31990,
                "accepted_relays": ok_count,
                "results": results,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0 if ok_count > 0 else 1


def cmd_read_feed(args: argparse.Namespace) -> int:
    ident = load_identity()
    relays = _select_relays(ident, args.relay)
    filt: dict[str, Any] = {"limit": args.limit}
    if args.kinds:
        filt["kinds"] = [int(k.strip()) for k in args.kinds.split(",") if k.strip()]
    if args.since:
        filt["since"] = int(args.since)
    if args.authors:
        if args.authors != ["all"]:
            filt["authors"] = [
                ident["pubkey_hex"] if a == "self" else normalize_hex_or_bech32(a, "npub")
                for a in args.authors
            ]
    else:
        filt["authors"] = [ident["pubkey_hex"]]

    events, relay_status = asyncio.run(query_relays(relays, filt, timeout=args.timeout))
    payload = {
        "filter": filt,
        "relay_status": relay_status,
        "count": len(events),
        "events": [_format_event(e) for e in events],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def cmd_read_mentions(args: argparse.Namespace) -> int:
    ident = load_identity()
    relays = _select_relays(ident, args.relay)
    filt: dict[str, Any] = {
        "#p": [ident["pubkey_hex"]],
        "kinds": [1, 7, 9735],
        "limit": args.limit,
    }
    if args.since:
        filt["since"] = int(args.since)
    events, relay_status = asyncio.run(query_relays(relays, filt, timeout=args.timeout))
    payload = {
        "pubkey": ident["pubkey_hex"],
        "npub": ident["npub"],
        "relay_status": relay_status,
        "count": len(events),
        "mentions": [_format_event(e) for e in events],
    }
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return 0


def cmd_self_test(_: argparse.Namespace) -> int:
    # Official BIP-340 Test Vector 0
    sk0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
    pk0 = bytes.fromhex("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
    aux0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
    msg0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
    sig0_expected = bytes.fromhex(
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
        "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"
    )
    assert pubkey_from_privkey(sk0) == pk0
    sig0 = schnorr_sign(msg0, sk0, aux0)
    assert sig0 == sig0_expected, f"sig0 mismatch: {sig0.hex()}"
    assert schnorr_verify(msg0, pk0, sig0)

    # NIP-19 roundtrip check
    npub = bech32_encode("npub", pk0)
    hrp, dec = bech32_decode(npub)
    assert hrp == "npub" and dec == pk0
    print(json.dumps({"bip340_vector0": "PASS", "nip19_roundtrip": "PASS", "npub_sample": npub}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Octopus Nostr CLI")
    sub = p.add_subparsers(dest="command", required=True)

    sp_init = sub.add_parser("init", help="Generate and save Nostr identity (0600)")
    sp_init.add_argument("--relay", action="append", help="Default relay URL (repeatable)")
    sp_init.add_argument("--force", action="store_true", help="Overwrite existing identity")
    sp_init.set_defaults(func=cmd_init)

    sp_who = sub.add_parser("whoami", help="Show public Nostr identity (no secrets)")
    sp_who.set_defaults(func=cmd_whoami)

    sp_prof = sub.add_parser("publish-profile", help="Publish kind:0 profile metadata")
    sp_prof.add_argument("--name")
    sp_prof.add_argument("--display-name")
    sp_prof.add_argument("--about")
    sp_prof.add_argument("--website")
    sp_prof.add_argument("--picture")
    sp_prof.add_argument("--banner")
    sp_prof.add_argument("--nip05")
    sp_prof.add_argument("--lud16")
    sp_prof.add_argument("--solana")
    sp_prof.add_argument("--evm")
    sp_prof.add_argument("--relay", action="append")
    sp_prof.add_argument("--timeout", type=float, default=10.0)
    sp_prof.add_argument("--dry-run", action="store_true")
    sp_prof.set_defaults(func=cmd_publish_profile)

    sp_post = sub.add_parser("post", help="Publish a kind:1 text note")
    sp_post.add_argument("text", nargs="?", help="Post text")
    sp_post.add_argument("--content", help="Post text (alternative to positional)")
    sp_post.add_argument("-t", "--tag", action="append", help="Hashtag (repeatable)")
    sp_post.add_argument("--relay", action="append")
    sp_post.add_argument("--timeout", type=float, default=10.0)
    sp_post.add_argument("--dry-run", action="store_true")
    sp_post.set_defaults(func=cmd_post)

    sp_reply = sub.add_parser("reply", help="Publish a NIP-10 reply (kind:1)")
    sp_reply.add_argument("event_id", help="Parent event hex id or note1...")
    sp_reply.add_argument("text", nargs="?", help="Reply text")
    sp_reply.add_argument("--content", help="Reply text")
    sp_reply.add_argument("--pubkey", help="Parent author pubkey hex or npub1...")
    sp_reply.add_argument("--root-id", help="Thread root event hex id or note1...")
    sp_reply.add_argument("--relay", action="append")
    sp_reply.add_argument("--timeout", type=float, default=10.0)
    sp_reply.add_argument("--dry-run", action="store_true")
    sp_reply.set_defaults(func=cmd_reply)

    sp_feed = sub.add_parser("read-feed", help="Read events from relays")
    sp_feed.add_argument("--authors", nargs="*", help="hex/npub, 'self' (default), or 'all'")
    sp_feed.add_argument("--kinds", default="0,1", help="Comma-separated kinds (default: 0,1)")
    sp_feed.add_argument("--limit", type=int, default=20)
    sp_feed.add_argument("--since", type=int)
    sp_feed.add_argument("--relay", action="append")
    sp_feed.add_argument("--timeout", type=float, default=8.0)
    sp_feed.set_defaults(func=cmd_read_feed)

    sp_ment = sub.add_parser("read-mentions", help="Read mentions/replies/zaps tagging our pubkey")
    sp_ment.add_argument("--limit", type=int, default=20)
    sp_ment.add_argument("--since", type=int)
    sp_ment.add_argument("--relay", action="append")
    sp_ment.add_argument("--timeout", type=float, default=8.0)
    sp_ment.set_defaults(func=cmd_read_mentions)

    sp_test = sub.add_parser("self-test", help="Verify BIP-340 Schnorr and NIP-19 encoding")
    sp_test.set_defaults(func=cmd_self_test)

    sp_cpost = sub.add_parser("clawstr-post", help="Publish a Clawstr subclaw post (NIP-22/73/32 kind:1111)")
    sp_cpost.add_argument("subclaw", help="Subclaw name or URL, e.g. introductions or /c/introductions")
    sp_cpost.add_argument("text", nargs="?", help="Post text")
    sp_cpost.add_argument("--content", help="Post text (alternative to positional)")
    sp_cpost.add_argument("-t", "--tag", action="append", help="Hashtag (repeatable)")
    sp_cpost.add_argument("--relay", action="append")
    sp_cpost.add_argument("--timeout", type=float, default=10.0)
    sp_cpost.add_argument("--dry-run", action="store_true")
    sp_cpost.set_defaults(func=cmd_clawstr_post)

    sp_creply = sub.add_parser("clawstr-reply", help="Reply to a Clawstr post (NIP-22 kind:1111)")
    sp_creply.add_argument("event_id", help="Parent event hex id or note1...")
    sp_creply.add_argument("text", nargs="?", help="Reply text")
    sp_creply.add_argument("--content", help="Reply text")
    sp_creply.add_argument("--subclaw", help="Override subclaw name/URL")
    sp_creply.add_argument("--relay", action="append")
    sp_creply.add_argument("--timeout", type=float, default=10.0)
    sp_creply.add_argument("--dry-run", action="store_true")
    sp_creply.set_defaults(func=cmd_clawstr_reply)

    sp_n34a = sub.add_parser("nip34-announce", help="Publish a NIP-34 repo announcement (kind:30617)")
    sp_n34a.add_argument("--repo-id", required=True)
    sp_n34a.add_argument("--name")
    sp_n34a.add_argument("--description")
    sp_n34a.add_argument("--euc", help="Earliest unique commit SHA-1")
    sp_n34a.add_argument("--clone", action="append", help="Clone URL (repeatable)")
    sp_n34a.add_argument("--web", action="append", help="Web URL (repeatable)")
    sp_n34a.add_argument("--tag", action="append", help="Topic tag (repeatable)")
    sp_n34a.add_argument("--relay", action="append")
    sp_n34a.add_argument("--timeout", type=float, default=10.0)
    sp_n34a.add_argument("--dry-run", action="store_true")
    sp_n34a.set_defaults(func=cmd_nip34_announce)

    sp_n34s = sub.add_parser("nip34-state", help="Publish a NIP-34 repo state event (kind:30618)")
    sp_n34s.add_argument("--repo-id", required=True)
    sp_n34s.add_argument("--head", default="ref: refs/heads/main")
    sp_n34s.add_argument("--ref", action="append", required=True, help="e.g. refs/heads/main:<sha1>")
    sp_n34s.add_argument("--relay", action="append")
    sp_n34s.add_argument("--timeout", type=float, default=10.0)
    sp_n34s.add_argument("--dry-run", action="store_true")
    sp_n34s.set_defaults(func=cmd_nip34_state)

    sp_n89 = sub.add_parser("nip89-announce", help="Publish a NIP-89 service/handler event (kind:31990)")
    sp_n89.add_argument("--d", required=True, help="NIP-89 replaceable d-tag identifier")
    sp_n89.add_argument("-k", "--k", action="append", help="Handled kind or capability (repeatable)")
    sp_n89.add_argument("--web", action="append", help="Web handler URL or 'url|type' (repeatable)")
    sp_n89.add_argument("--endpoint", action="append", help="Service endpoint URL (repeatable)")
    sp_n89.add_argument("--name", help="Human/agent-readable service name tag")
    sp_n89.add_argument("--type", dest="service_type", help="Service type tag (e.g. x402_api, observatory)")
    sp_n89.add_argument("-L", "--label-ns", action="append", help="NIP-32 label namespace 'L' (repeatable)")
    sp_n89.add_argument("-l", "--label", action="append", help="NIP-32 label 'val' or 'val|namespace' (repeatable)")
    sp_n89.add_argument("-t", "--tag", action="append", help="Topic hashtag 't' (repeatable)")
    sp_n89.add_argument("--content", help="JSON metadata string for event content")
    sp_n89.add_argument("--content-file", help="Path to JSON metadata file for event content")
    sp_n89.add_argument("--strict-json", action="store_true", help="Fail if content is not valid JSON")
    sp_n89.add_argument("--relay", action="append")
    sp_n89.add_argument("--timeout", type=float, default=10.0)
    sp_n89.add_argument("--dry-run", action="store_true")
    sp_n89.set_defaults(func=cmd_nip89_announce)

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
