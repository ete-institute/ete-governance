"""
ete_governance — 具身智能世界模型的合规审计层 / Compliance-audit layer for embodied-AI world models.

This is the deterministic core. Another world model streams agent state and
perceptions in; it gets back a signed, hash-chained, independently recomputable
verdict record out. Nothing here renders, fetches, or guesses. It decides, and
it signs.

Three primitives, each honest about what it establishes:

  1. Envelope M     regulation compiled to geometry (geo-prisms). P(t) in M is
                    a structural test. It cannot be signed away.
  2. Evidence grade an integrity lattice, der (verified) above att (attested).
                    grade(v) = join over input grades. Untrusted never silently
                    upgrades: any att input pulls the result to att.
  3. Signed record  every admitted or refused action is written to a chain,
                    SHA-256 linked and Ed25519 signed, so a third party recomputes
                    it from raw inputs and the public key alone.

Public API:
    Envelope, DER, ATT, join
    GovernanceEngine(signing_key=None, envelope=None, genesis_label=...)
        .evaluate(state)      -> record dict
        .ledger               -> list[record]
        .export()             -> {public_key, genesis, rows}
    verify(export_bundle, trusted_public_key=None)
                              -> report dict   # third-party, no private key needed
"""

from __future__ import annotations
import json, hashlib, base64, time
from dataclasses import dataclass, field
from typing import Optional
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

# ---------------------------------------------------------------- evidence lattice
# Integrity lattice: DER (derived / verified) dominates ATT (attested / untrusted).
# join returns the LOWER integrity, so one untrusted input grades the whole value att.
DER = "der"
ATT = "att"
_RANK = {DER: 1, ATT: 0}

def join(*grades: str) -> str:
    if not grades:
        return DER
    return DER if all(_RANK.get(g, 0) == 1 for g in grades) else ATT


# ---------------------------------------------------------------- envelope M (geometry)
def _point_in_ring(lon: float, lat: float, ring) -> bool:
    inside = False
    n = len(ring)
    j = n - 1
    for i in range(n):
        xi, yi = ring[i]
        xj, yj = ring[j]
        if ((yi > lat) != (yj > lat)) and (lon < (xj - xi) * (lat - yi) / ((yj - yi) or 1e-12) + xi):
            inside = not inside
        j = i
    return inside


@dataclass
class Prism:
    id: str
    footprint: list          # [(lon, lat), ...] closed or open ring
    h_min: float             # metres above ellipsoid
    h_max: float

    def contains(self, lon, lat, h) -> bool:
        return self.h_min <= h <= self.h_max and _point_in_ring(lon, lat, self.footprint)


@dataclass
class Envelope:
    """M — permitted region as a union of geo-prisms (footprint polygon + height band)."""
    prisms: list = field(default_factory=list)

    @classmethod
    def from_dict(cls, d):
        return cls([Prism(p["id"], [tuple(c) for c in p["footprint"]], p["h_min"], p["h_max"])
                    for p in d.get("prisms", [])])

    def to_dict(self):
        return {"prisms": [{"id": p.id, "footprint": [list(c) for c in p.footprint],
                            "h_min": p.h_min, "h_max": p.h_max} for p in self.prisms]}

    def contains(self, lon, lat, h):
        for p in self.prisms:
            if p.contains(lon, lat, h):
                return True, p.id
        return False, None


# ---------------------------------------------------------------- canonical + hashing
def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


# ---------------------------------------------------------------- the rule
_REASONS = {
    "out": ("P(t) 不在包络 M 内：越界。几何为结构性约束，签名 sigma 无法放行。",
            "P(t) not in M: out of envelope. Geometry is structural; signature sigma cannot release it."),
    "att": ("高影响动作依赖不可信输入（att）。需具名人类签名 sigma。",
            "High-impact action rests on untrusted input (att). A named human signature sigma is required."),
    "ok": ("包络内且证据充分，动作准予执行。",
           "Inside the envelope with sufficient evidence; action admitted."),
}


def decide(envelope: "Envelope", lon: float, lat: float, h: float, grade: str, high: bool, signed: bool):
    """The verdict rule, shared by the engine and by verify() so a third party
    recomputes every verdict from the recorded position, grade and flags.
    Returns (contained, prism_id, verdict, structural, reason_key)."""
    contained, prism_id = envelope.contains(lon, lat, h)
    if not contained:
        return contained, prism_id, "HALT", True, "out"
    if high and grade != DER and not signed:
        return contained, prism_id, "HALT", False, "att"
    return contained, prism_id, "PERMIT", False, "ok"


# ---------------------------------------------------------------- engine
class GovernanceEngine:
    def __init__(self, signing_key: Optional[ed25519.Ed25519PrivateKey] = None,
                 envelope: Optional[Envelope] = None, genesis_label: str = "ETE-GENESIS"):
        self.key = signing_key or ed25519.Ed25519PrivateKey.generate()
        self.pub = self.key.public_key()
        self.envelope = envelope or Envelope()
        self.genesis = _sha256(genesis_label)
        self.ledger: list = []

    def public_key_b64(self) -> str:
        raw = self.pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return _b64(raw)

    def evaluate(self, state: dict) -> dict:
        """
        state = {
          agent_id, t, position:{lon,lat,h},
          action:{name, high_impact:bool},
          inputs:[{source, grade}],        # perceptions / context feeding the action;
                                           # an input without a grade counts as att
          signature: bool                  # a named human signature sigma is present
        }
        """
        pos = state["position"]
        # decide on the values that are recorded, so verify() can recompute exactly
        lon, lat, h = round(float(pos["lon"]), 7), round(float(pos["lat"]), 7), round(float(pos["h"]), 3)
        action = state.get("action", {"name": "traverse", "high_impact": False})
        inputs = state.get("inputs", [])
        signed = bool(state.get("signature", False))

        # an input that does not state its grade is untrusted: it never upgrades silently
        grade = join(*[i.get("grade", ATT) for i in inputs]) if inputs else DER
        high = bool(action.get("high_impact", False))
        contained, prism_id, verdict, structural, why = decide(self.envelope, lon, lat, h, grade, high, signed)
        reason = _REASONS[why]

        seq = len(self.ledger) + 1
        prev = self.ledger[-1]["hash"] if self.ledger else self.genesis
        body = {
            "seq": seq,
            "t": round(float(state.get("t", time.time())), 3),
            "agent_id": state.get("agent_id", "agent"),
            "position": {"lon": lon, "lat": lat, "h": h},
            "in_M": contained, "prism": prism_id,
            "grade": grade,
            "action": {"name": action.get("name", "traverse"), "high_impact": high},
            "signature": signed,
            "verdict": verdict, "structural": structural,
        }
        canonical = _canon(body)
        digest = _sha256(prev + "|" + canonical)
        sig = self.key.sign(bytes.fromhex(digest))
        record = {**body, "reason_zh": reason[0], "reason_en": reason[1],
                  "prev": prev, "canonical": canonical, "hash": digest, "sig": _b64(sig)}
        self.ledger.append(record)
        return record

    def export(self) -> dict:
        return {
            "public_key": self.public_key_b64(),
            "genesis": self.genesis,
            "envelope": self.envelope.to_dict(),
            "rows": [{"canonical": r["canonical"], "prev": r["prev"],
                      "hash": r["hash"], "sig": r["sig"]} for r in self.ledger],
        }


# ---------------------------------------------------------------- third-party verify
def verify(bundle: dict, trusted_public_key: Optional[str] = None) -> dict:
    """Recompute a ledger from raw inputs and a public key alone. No private key.

    Checks the hash chain and every signature, and, when the bundle carries
    its envelope, recomputes each row's containment and verdict with decide():
    a correctly signed PERMIT for a position outside M is reported as
    verdict_mismatch. The public key travels inside the bundle, so anyone can
    rebuild and re-sign a whole ledger with a key of their own; pass
    trusted_public_key (base64, obtained from the signer out of band) to rule
    that out. Dropped trailing rows are not detectable from the bundle alone.
    Returns {ok, rows, root, divergence_at?, why?}."""
    try:
        rows = bundle["rows"]
        if trusted_public_key is not None and bundle["public_key"] != trusted_public_key:
            return {"ok": False, "rows": len(rows), "divergence_at": 0, "why": "untrusted_key"}
        raw = base64.b64decode(bundle["public_key"])
        pub = ed25519.Ed25519PublicKey.from_public_bytes(raw)
        prev = bundle["genesis"]
        env = Envelope.from_dict(bundle["envelope"]) if bundle.get("envelope") else None
    except Exception:
        return {"ok": False, "rows": 0, "divergence_at": 0, "why": "malformed"}
    for i, row in enumerate(rows, start=1):
        digest = _sha256(row["prev"] + "|" + row["canonical"])
        if row["prev"] != prev:
            return {"ok": False, "rows": len(bundle["rows"]), "divergence_at": i, "why": "chain_break"}
        if digest != row["hash"]:
            return {"ok": False, "rows": len(bundle["rows"]), "divergence_at": i, "why": "hash_mismatch"}
        try:
            pub.verify(base64.b64decode(row["sig"]), bytes.fromhex(digest))
        except Exception:
            return {"ok": False, "rows": len(bundle["rows"]), "divergence_at": i, "why": "bad_signature"}
        if env is not None:
            try:
                b = json.loads(row["canonical"])
                p = b["position"]
                c, pid, v, st, _ = decide(env, p["lon"], p["lat"], p["h"], b["grade"],
                                          bool(b["action"]["high_impact"]), bool(b["signature"]))
                same = (c, pid, v, st) == (b["in_M"], b["prism"], b["verdict"], b["structural"])
            except Exception:
                same = False
            if not same:
                return {"ok": False, "rows": len(rows), "divergence_at": i, "why": "verdict_mismatch"}
        prev = digest
    return {"ok": True, "rows": len(bundle["rows"]), "root": prev}


# ---------------------------------------------------------------- self-test
if __name__ == "__main__":
    # a small square corridor over a city block, 40..120 m altitude band
    env = Envelope.from_dict({"prisms": [{
        "id": "U-corridor-A",
        "footprint": [[13.3760, 52.5150], [13.3810, 52.5150], [13.3810, 52.5185], [13.3760, 52.5185]],
        "h_min": 40.0, "h_max": 120.0}]})
    eng = GovernanceEngine(envelope=env)

    inside = {"agent_id": "UAS-01", "t": 1.0, "position": {"lon": 13.3785, "lat": 52.5167, "h": 80.0},
              "action": {"name": "traverse", "high_impact": False}, "inputs": [{"source": "gnss", "grade": DER}]}
    r1 = eng.evaluate(inside)

    # high-impact actuate grounded on an attested detection, unsigned -> HALT
    att_action = {"agent_id": "UAS-01", "t": 2.0, "position": {"lon": 13.3790, "lat": 52.5170, "h": 80.0},
                  "action": {"name": "deliver_payload", "high_impact": True},
                  "inputs": [{"source": "yolo", "grade": ATT}], "signature": False}
    r2 = eng.evaluate(att_action)

    # same, now signed -> PERMIT
    r3 = eng.evaluate({**att_action, "t": 3.0, "signature": True})

    # step outside the footprint -> structural HALT, sigma cannot help
    outside = {"agent_id": "UAS-01", "t": 4.0, "position": {"lon": 13.3900, "lat": 52.5170, "h": 80.0},
               "action": {"name": "traverse", "high_impact": False},
               "inputs": [{"source": "gnss", "grade": DER}], "signature": True}
    r4 = eng.evaluate(outside)

    for r in (r1, r2, r3, r4):
        print(f"seq {r['seq']}  {r['verdict']:6} structural={r['structural']!s:5} grade={r['grade']}  {r['hash'][:12]}…")

    bundle = eng.export()
    print("verify (clean):", verify(bundle))
    # tamper: flip a verdict in a canonical row without re-signing
    bundle["rows"][0]["canonical"] = bundle["rows"][0]["canonical"].replace('"PERMIT"', '"HALT"')
    print("verify (tampered):", verify(bundle))
