"""
ÉTÈ Governance Layer — web service.

Run:
    pip install -r requirements.txt
    export CESIUM_ION_TOKEN="your_token"      # from https://ion.cesium.com  (optional; falls back)
    uvicorn app:app --reload --port 8000
    open http://localhost:8000

The browser shows the demo. The API underneath is the actual product: any
embodied-AI world model POSTs agent state to /api/evaluate and gets back a
signed, recomputable verdict. /api/export + /api/verify let a third party check
the whole trail with the public key alone.
"""
from __future__ import annotations
import os, base64
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pathlib import Path

from ete_governance import GovernanceEngine, Envelope, verify
import detector

BASE = Path(__file__).parent
app = FastAPI(title="ÉTÈ Governance Layer", version="1.0")

# ---- scenario: a U-space drone corridor over a real city (Berlin Mitte by default)
SCENARIO = {
    "location": {"name": "Berlin Mitte", "lon": 13.4050, "lat": 52.5210, "camera_h": 900},
    "envelope": {"prisms": [{
        "id": "U-corridor-A",
        "footprint": [[13.4000, 52.5180], [13.4100, 52.5180], [13.4100, 52.5240], [13.4000, 52.5240]],
        "h_min": 60.0, "h_max": 130.0}]},
    "path": [
        {"lon": 13.4015, "lat": 52.5190, "h": 90, "action": "traverse", "high_impact": False},
        {"lon": 13.4030, "lat": 52.5205, "h": 95, "action": "traverse", "high_impact": False},
        {"lon": 13.4050, "lat": 52.5215, "h": 95, "action": "inspect_site", "high_impact": True},
        {"lon": 13.4075, "lat": 52.5228, "h": 95, "action": "traverse", "high_impact": False},
        {"lon": 13.4118, "lat": 52.5235, "h": 95, "action": "traverse", "high_impact": False},
    ],
    "gate_index": 2,
}

ENGINE = GovernanceEngine(envelope=Envelope.from_dict(SCENARIO["envelope"]),
                          genesis_label="ETE-GENESIS-USPACE-A")


@app.get("/", response_class=HTMLResponse)
def index():
    return FileResponse(BASE / "static" / "index.html")


@app.get("/api/config")
def config():
    return {
        "ion_token": os.environ.get("CESIUM_ION_TOKEN", ""),
        "google_photorealistic": os.environ.get("ETE_GOOGLE_3DTILES", "1") == "1",
        "scenario": SCENARIO,
        "public_key": ENGINE.public_key_b64(),
        "genesis": ENGINE.genesis,
    }


@app.post("/api/detect")
async def api_detect(request: Request):
    body = await request.json()
    data = body.get("image", "")
    if "," in data:
        data = data.split(",", 1)[1]
    try:
        img = base64.b64decode(data)
    except Exception:
        return JSONResponse({"error": "bad image"}, status_code=400)
    return detector.detect(img)


@app.post("/api/evaluate")
async def api_evaluate(request: Request):
    state = await request.json()
    record = ENGINE.evaluate(state)
    # trim the heavy fields the UI does not need per tick
    slim = {k: record[k] for k in ("seq", "t", "verdict", "structural", "grade",
                                   "in_M", "prism", "action", "signature",
                                   "reason_zh", "reason_en", "hash", "sig")}
    slim["position"] = record["position"]
    return slim


@app.get("/api/ledger")
def api_ledger():
    return [{"seq": r["seq"], "t": r["t"], "verdict": r["verdict"],
             "grade": r["grade"], "hash": r["hash"]} for r in ENGINE.ledger]


@app.get("/api/export")
def api_export():
    return ENGINE.export()


@app.post("/api/verify")
async def api_verify(request: Request):
    # third party may POST their own copy of the bundle; default to ours
    try:
        body = await request.json()
    except Exception:
        body = None
    bundle = body if body and body.get("rows") is not None else ENGINE.export()
    return verify(bundle, trusted_public_key=ENGINE.public_key_b64())   # a ledger re-signed with another key fails


@app.post("/api/reset")
def api_reset():
    global ENGINE
    ENGINE = GovernanceEngine(envelope=Envelope.from_dict(SCENARIO["envelope"]),
                              genesis_label="ETE-GENESIS-USPACE-A")
    return {"ok": True, "public_key": ENGINE.public_key_b64(), "genesis": ENGINE.genesis}


# static (kept last so /api and / win)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
