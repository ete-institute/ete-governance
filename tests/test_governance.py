import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from ete_governance import Envelope, GovernanceEngine, verify, DER, _canon, _sha256, _b64

ENV = Envelope.from_dict({"prisms": [{"id": "A", "footprint": [[0, 0], [1, 0], [1, 1], [0, 1]], "h_min": 0, "h_max": 100}]})


def state(lon=.5, lat=.5, high=False, inputs=None, signed=False):
    return {"agent_id": "a", "t": 1.0, "position": {"lon": lon, "lat": lat, "h": 10},
            "action": {"name": "act", "high_impact": high}, "inputs": inputs or [], "signature": signed}


def test_ungraded_input_is_untrusted():
    r = GovernanceEngine(envelope=ENV).evaluate(state(high=True, inputs=[{"source": "yolo"}]))
    assert (r["verdict"], r["grade"]) == ("HALT", "att")
    r = GovernanceEngine(envelope=ENV).evaluate(state(high=True, inputs=[{"source": "gnss", "grade": DER}]))
    assert r["verdict"] == "PERMIT"


def test_clean_ledger_verifies_and_recomputes():
    eng = GovernanceEngine(envelope=ENV)
    for s in (state(), state(lon=5), state(high=True, inputs=[{"source": "x", "grade": "att"}]),
              state(high=True, inputs=[{"source": "x", "grade": "att"}], signed=True)):
        eng.evaluate(s)
    assert verify(eng.export())["ok"]
    assert verify(eng.export(), trusted_public_key=eng.public_key_b64())["ok"]


def signed_bundle(eng, body):
    c = _canon(body); d = _sha256(eng.genesis + "|" + c)
    return {"public_key": eng.public_key_b64(), "genesis": eng.genesis, "envelope": ENV.to_dict(),
            "rows": [{"canonical": c, "prev": eng.genesis, "hash": d, "sig": _b64(eng.key.sign(bytes.fromhex(d)))}]}


def test_signed_permit_outside_envelope_is_caught():
    eng = GovernanceEngine(envelope=ENV)
    body = {"seq": 1, "t": 1.0, "agent_id": "a", "position": {"lon": 5.0, "lat": 5.0, "h": 10.0}, "in_M": True,
            "prism": "A", "grade": "der", "action": {"name": "traverse", "high_impact": False},
            "signature": False, "verdict": "PERMIT", "structural": False}
    assert verify(signed_bundle(eng, body)) == {"ok": False, "rows": 1, "divergence_at": 1, "why": "verdict_mismatch"}


def test_resigned_ledger_fails_against_trusted_key():
    honest, forger = GovernanceEngine(envelope=ENV), GovernanceEngine(envelope=ENV)
    honest.evaluate(state()); forger.evaluate(state(lon=.6))
    assert verify(forger.export())["ok"]                       # self-consistent
    assert verify(forger.export(), trusted_public_key=honest.public_key_b64())["why"] == "untrusted_key"


def test_malformed_bundle_returns_not_ok():
    assert verify({})["ok"] is False
