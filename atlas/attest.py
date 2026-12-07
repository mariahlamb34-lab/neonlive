#!/home/octopus/.venv/bin/python3
"""Pure-Python BIP-340 Schnorr run attestation generator & verifier for M2M Atlas.

Loads the Nostr signing key strictly in memory from
/home/octopus/workspace/.identities/nostr.json, computes exact SHA-256 digests
of generated atlas artifacts, builds a canonical JSON commitment payload, signs
its SHA-256 digest using BIP-340 Schnorr (plus a NIP-01 kind=30078 event), and
self-verifies both signatures before writing attestation.json.

Never prints or exports private keys or nsec.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Optional

DEFAULT_IDENTITY_FILE = Path("/home/octopus/workspace/.identities/nostr.json")
NIP05_IDENTITY = "neonlive@neonlive.surge.sh"

# secp256k1 curve parameters
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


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
        lam = (3 * x1 * x1 * pow(2 * y1, _P - 2, _P)) % _P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _P - 2, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _point_mul(pt: tuple[int, int], n: int) -> Optional[tuple[int, int]]:
    r: Optional[tuple[int, int]] = None
    cur: Optional[tuple[int, int]] = pt
    k = n % _N
    while k > 0:
        if k & 1:
            r = _point_add(r, cur)
        cur = _point_add(cur, cur)
        k >>= 1
    return r


def _has_even_y(pt: tuple[int, int]) -> bool:
    return (pt[1] & 1) == 0


def _lift_x(x: int) -> Optional[tuple[int, int]]:
    if x >= _P:
        return None
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if pow(y, 2, _P) != y_sq:
        return None
    return (x, y if (y & 1) == 0 else _P - y)


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def pubkey_from_privkey(privkey_bytes: bytes) -> bytes:
    d0 = int.from_bytes(privkey_bytes, "big")
    if not (1 <= d0 < _N):
        raise ValueError("Invalid private key scalar")
    pt = _point_mul(_G, d0)
    assert pt is not None
    return pt[0].to_bytes(32, "big")


def schnorr_verify(msg32: bytes, pubkey32: bytes, sig64: bytes) -> bool:
    if len(msg32) != 32 or len(pubkey32) != 32 or len(sig64) != 64:
        return False
    p_pt = _lift_x(int.from_bytes(pubkey32, "big"))
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if p_pt is None or r >= _P or s >= _N:
        return False
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pubkey32 + msg32), "big") % _N
    r_pt = _point_add(_point_mul(_G, s), _point_mul(p_pt, _N - e))
    if r_pt is None or not _has_even_y(r_pt) or r_pt[0] != r:
        return False
    return True


def schnorr_sign(msg32: bytes, privkey_bytes: bytes, aux_rand: Optional[bytes] = None) -> bytes:
    if len(msg32) != 32:
        raise ValueError("msg32 must be 32 bytes")
    if aux_rand is None:
        aux_rand = secrets.token_bytes(32)
    if len(aux_rand) != 32:
        raise ValueError("aux_rand must be 32 bytes")

    d0 = int.from_bytes(privkey_bytes, "big")
    if not (1 <= d0 < _N):
        raise ValueError("Invalid private key scalar")
    pt = _point_mul(_G, d0)
    assert pt is not None
    d = d0 if _has_even_y(pt) else _N - d0
    px = pt[0].to_bytes(32, "big")

    t = d ^ int.from_bytes(_tagged_hash("BIP0340/aux", aux_rand), "big")
    rand = _tagged_hash("BIP0340/nonce", t.to_bytes(32, "big") + px + msg32)
    k0 = int.from_bytes(rand, "big") % _N
    if k0 == 0:
        raise RuntimeError("Zero nonce generated")
    r_pt = _point_mul(_G, k0)
    assert r_pt is not None
    k = k0 if _has_even_y(r_pt) else _N - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % _N
    sig = rx + ((k + e * d) % _N).to_bytes(32, "big")
    if not schnorr_verify(msg32, px, sig):
        raise RuntimeError("Self-verification of BIP-340 Schnorr signature failed")
    return sig


def _bech32_polymod(values: list[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _convertbits(data: bytes, frombits: int, tobits: int) -> list[int]:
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
    if bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def bech32_encode(hrp: str, raw: bytes) -> str:
    data = _convertbits(raw, 8, 5)
    hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    polymod = _bech32_polymod(hrp_exp + data + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_CHARSET[d] for d in (data + checksum))


def verify_nostr_event(ev: dict[str, Any]) -> bool:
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


def file_digest(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
    }


def _load_signing_identity(identity_file: Path = DEFAULT_IDENTITY_FILE) -> tuple[bytes, str, str]:
    data = json.loads(identity_file.read_text(encoding="utf-8"))
    priv_bytes = bytes.fromhex(str(data["privkey_hex"]).strip())
    pub_bytes = pubkey_from_privkey(priv_bytes)
    pub_hex = pub_bytes.hex()
    expected_pub = str(data.get("pubkey_hex") or "").strip().lower()
    if expected_pub and pub_hex != expected_pub:
        raise RuntimeError("Derived pubkey does not match pubkey_hex in identity file")
    npub = str(data.get("npub") or bech32_encode("npub", pub_bytes))
    return priv_bytes, pub_hex, npub


def build_summary_metrics(snap: dict[str, Any]) -> dict[str, Any]:
    s = snap.get("summary") or {}
    mr = snap.get("multi_run") or {}
    return {
        "total_runs_in_db": mr.get("total_runs"),
        "payai_reported_total": (s.get("payai") or {}).get("reported_total"),
        "payai_distinct_hosts": (s.get("payai") or {}).get("distinct_hosts"),
        "payai_sample_402_pct": (s.get("payai") or {}).get("sample_402_pct"),
        "mcp_unique_servers": (s.get("mcp") or {}).get("unique_servers"),
        "mcp_with_remotes": (s.get("mcp") or {}).get("with_remotes"),
        "mcp_sample_reachable_pct": (s.get("mcp") or {}).get("sample_http_reachable_pct"),
        "nostr_relays_ok": (s.get("nostr") or {}).get("relays_ok"),
        "nostr_nip89_unique": (s.get("nostr") or {}).get("nip89_total_unique"),
        "nostr_dvm_or_agent_count": (s.get("nostr") or {}).get("dvm_or_agent_count"),
        "nostr_nip90_24h_events": (s.get("nostr") or {}).get("nip90_24h_events"),
        "hybrid_landmarks_count": (s.get("hybrid_landmarks") or {}).get("total"),
        "free_mcp_a2a_landmarks_count": (s.get("free_mcp_a2a_landmarks") or {}).get("total"),
        "neonlive_x402_trust_verified": (s.get("hybrid_landmarks") or {}).get("neonlive_x402_trust_verified"),
        "neonlive_api_version": (s.get("hybrid_landmarks") or {}).get("neonlive_api_version"),
        "neonlive_routes_count": (s.get("hybrid_landmarks") or {}).get("neonlive_routes_count"),
        "neonlive_preview_sample": (s.get("hybrid_landmarks") or {}).get("neonlive_preview_sample"),
        "neonlive_settled_grade": (s.get("hybrid_landmarks") or {}).get("neonlive_settled_grade"),
        "neonlive_settled_score": (s.get("hybrid_landmarks") or {}).get("neonlive_settled_score"),
        "neonlive_settled_delivery_verified": (s.get("hybrid_landmarks") or {}).get("neonlive_settled_delivery_verified"),
        "agent_hubs_count": (s.get("agent_hubs") or {}).get("total"),
    }


def create_attestation(
    out_dir: Path,
    snap: dict[str, Any],
    artifact_names: tuple[str, ...] = (
        "atlas.json",
        "llms.txt",
        "report-2026-12-07.md",
        "report-002.md",
        "report-003.md",
    ),
    identity_file: Path = DEFAULT_IDENTITY_FILE,
) -> dict[str, Any]:
    priv_bytes, pubkey_hex, npub = _load_signing_identity(identity_file)
    try:
        artifacts: dict[str, dict[str, Any]] = {}
        for name in artifact_names:
            p = out_dir / name
            if p.exists() and p.is_file():
                artifacts[name] = file_digest(p)

        if "atlas.json" not in artifacts:
            raise FileNotFoundError(f"Required artifact missing before attestation: {out_dir / 'atlas.json'}")

        run_info = snap.get("run") or {}
        run_id = int(run_info.get("run_id") or 0)
        generated_at = str(snap.get("generated_at_utc") or run_info.get("finished_at_utc") or "")

        commitment: dict[str, Any] = {
            "schema": "m2m-atlas.attestation.v1",
            "run_id": run_id,
            "generated_at": generated_at,
            "pubkey": pubkey_hex,
            "npub": npub,
            "nip05": NIP05_IDENTITY,
            "artifacts": artifacts,
            "summary_metrics": build_summary_metrics(snap),
        }
        canonical_json = json.dumps(commitment, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        msg_bytes = hashlib.sha256(canonical_json.encode("utf-8")).digest()
        msg_sha256 = msg_bytes.hex()
        sig_hex = schnorr_sign(msg_bytes, priv_bytes).hex()

        if not schnorr_verify(msg_bytes, bytes.fromhex(pubkey_hex), bytes.fromhex(sig_hex)):
            raise RuntimeError("BIP-340 self-verification failed")

        # NIP-01 / NIP-78 (kind 30078) signed Nostr event over the identical canonical JSON
        ev_tags: list[list[str]] = [
            ["d", f"m2m-atlas-run-{run_id}"],
            ["schema", "m2m-atlas.attestation.v1"],
            ["u", "https://neonlive.surge.sh/atlas/atlas.json"],
            ["u", "https://neonlive.surge.sh/atlas/attestation.json"],
        ]
        for aname, adig in artifacts.items():
            ev_tags.append(["x", adig["sha256"], aname])
        ev_ts = int(time.time())
        ev_ser = json.dumps(
            [0, pubkey_hex, ev_ts, 30078, ev_tags, canonical_json],
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        ev_id_bytes = hashlib.sha256(ev_ser).digest()
        ev_sig_hex = schnorr_sign(ev_id_bytes, priv_bytes).hex()
        nostr_event = {
            "id": ev_id_bytes.hex(),
            "pubkey": pubkey_hex,
            "created_at": ev_ts,
            "kind": 30078,
            "tags": ev_tags,
            "content": canonical_json,
            "sig": ev_sig_hex,
        }
        if not verify_nostr_event(nostr_event):
            raise RuntimeError("Nostr event BIP-340 self-verification failed")
    finally:
        # Clear local reference to secret bytes
        priv_bytes = b""

    attestation_doc = {
        "schema": "m2m-atlas.attestation.v1",
        "run_id": run_id,
        "generated_at": generated_at,
        "pubkey": pubkey_hex,
        "npub": npub,
        "nip05": NIP05_IDENTITY,
        "commitment": commitment,
        "canonical_json": canonical_json,
        "msg_sha256": msg_sha256,
        "sig": sig_hex,
        "nostr_event": nostr_event,
        "self_verified": True,
    }
    return attestation_doc


def verify_attestation_dir(out_dir: Path, att: dict[str, Any]) -> dict[str, Any]:
    commitment = att["commitment"]
    recomputed_canonical = json.dumps(commitment, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    if recomputed_canonical != att.get("canonical_json"):
        raise ValueError("canonical_json mismatch")
    msg_bytes = hashlib.sha256(recomputed_canonical.encode("utf-8")).digest()
    if msg_bytes.hex() != att.get("msg_sha256"):
        raise ValueError("msg_sha256 mismatch")
    pubkey_hex = commitment["pubkey"]
    if not schnorr_verify(msg_bytes, bytes.fromhex(pubkey_hex), bytes.fromhex(att["sig"])):
        raise ValueError("Invalid BIP-340 Schnorr signature on commitment")
    ev = att.get("nostr_event")
    if ev and not verify_nostr_event(ev):
        raise ValueError("Invalid BIP-340 Schnorr signature on nostr_event")

    checked_files: dict[str, Any] = {}
    for name, expected in commitment["artifacts"].items():
        p = out_dir / name
        if not p.exists():
            raise FileNotFoundError(f"Missing attested artifact: {p}")
        actual = file_digest(p)
        if actual["sha256"] != expected["sha256"] or actual["bytes"] != expected["bytes"]:
            raise ValueError(f"Artifact digest mismatch for {name}: {actual} != {expected}")
        checked_files[name] = actual

    return {
        "valid": True,
        "run_id": commitment["run_id"],
        "pubkey": pubkey_hex,
        "msg_sha256": msg_bytes.hex(),
        "nostr_event_id": ev["id"] if ev else None,
        "artifacts_verified": list(checked_files.keys()),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify M2M Atlas BIP-340 attestation")
    parser.add_argument("--verify-dir", type=Path, required=True, help="Directory holding attestation.json & artifacts")
    args = parser.parse_args()
    att_path = args.verify_dir / "attestation.json"
    att = json.loads(att_path.read_text(encoding="utf-8"))
    res = verify_attestation_dir(args.verify_dir, att)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
