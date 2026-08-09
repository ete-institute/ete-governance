# ÉTÈ Governance Layer / 治理层

**具身智能世界模型的合规审计层 — the compliance-audit layer for embodied-AI world models.**

A world model renders space. This renders the *verdict*: a Python service that
takes an agent's state and perceptions and returns a signed, hash-chained,
independently recomputable compliance record. It sits over an existing GIS / 3D
world engine (CesiumJS here, real Google Photorealistic 3D Tiles or OSM
Buildings) rather than replacing it, so other embodied-intelligence systems plug
in through one HTTP call and inherit an audit trail they could not forge and a
regulator could recheck.

The demo flies a U-space drone corridor over a real city. The product is the API
underneath it.

---

## What it does, in one loop

1. **Render** the real world (Cesium + Google 3D Tiles / OSM Buildings).
2. **Perceive** with real object detection (YOLO if installed, deterministic
   stub otherwise). Every detection is graded `att` (attested): a sensor said so;
   the core did not derive it and cannot recompute it.
3. **Decide** deterministically:
   - `P(t) ∈ M` — is the agent inside the geometric envelope compiled from the
     rule. Out of `M` is a **structural** halt. A human signature σ cannot lift it.
   - `grade(v) = ⨆ grade(xᵢ)` — one `att` input pulls the whole value to `att`.
     A high-impact action grounded on `att` is held until a **named** σ.
4. **Sign** every admitted *and refused* action into an Ed25519 / SHA-256 chain.
5. **Recompute** — a third party verifies the whole trail from the public key
   alone. Tamper with any row and verification names the exact `seq`.

---

## Run it

```bash
pip install -r requirements.txt
# free token at https://ion.cesium.com  (needed for real-world tiles)
export CESIUM_ION_TOKEN="your_ion_token"
# optional: real detection instead of the stub
pip install ultralytics
uvicorn app:app --reload --port 8000
# open http://localhost:8000
```

For Google Photorealistic 3D Tiles the ion token must have that asset (2275207)
enabled; otherwise it falls back to Cesium World Terrain plus OSM Buildings
automatically. To turn the Google layer off entirely: `export ETE_GOOGLE_3DTILES=0`.

---

## The API other world models call

The governance layer is stateless per call except for the chain it maintains.
Any embodied-AI stack streams state in and gets a signed verdict out.

```
POST /api/evaluate
{
  "agent_id": "UAS-01",
  "t": 12.4,
  "position": {"lon": 13.4050, "lat": 52.5215, "h": 95},
  "action":   {"name": "inspect_site", "high_impact": true},
  "inputs":   [{"source": "yolo", "grade": "att"}],
  "signature": false
}
->
{ "seq": 7, "verdict": "HALT", "structural": false, "grade": "att",
  "in_M": true, "reason_en": "...", "hash": "...", "sig": "..." }
```

- `POST /api/detect`  — frame in (base64), attested detections out.
- `GET  /api/export`  — full signed bundle `{public_key, genesis, envelope, rows}`.
- `POST /api/verify`  — recompute a bundle (yours or one POSTed by a third party).
- `POST /api/reset`   — new signing session.

Or skip HTTP and import the core directly:

```python
from ete_governance import GovernanceEngine, Envelope, verify
eng = GovernanceEngine(envelope=Envelope.from_dict(my_envelope))
rec = eng.evaluate(agent_state)         # signed record
report = verify(eng.export())           # {'ok': True, 'root': '...'}
```

`python ete_governance.py` runs a self-test covering containment, grading,
signing, recompute, and tamper detection.

---

## Swapping the world engine

The front-end renderer is one adapter, not the product. The same `/api/evaluate`
core sits under any of these:

- **CesiumJS** — implemented here (real 3D Tiles, OSM Buildings).
- **Re:Earth Visualizer** — plugin over the same Cesium core; add a governance panel plugin.
- **3DStreet** — street-corridor safety over Google 3D Tiles + OSM; feed corridor geometry as `M`.
- **Flywave.gl** — lightweight Three.js terrain; call the API from the scene tick.
- **GeoSolutions Digital Twin Toolbox** — LAS/LiDAR and Shapefiles to 3D Tiles; `M` from the same footprints.
- **SPHR** — Gaussian-splat capture; grade splat-derived observations `att`, ground actions on σ.

To retarget a scenario, edit `SCENARIO` in `app.py`: the envelope `prisms`
(footprint polygon + height band), the agent `path`, and the camera. The
geometry is geographic, so a drone corridor, a port apron, or a substation
buffer are the same primitive at different coordinates.

---

## What this establishes, and what it does not

- It **establishes**: that a claimed action was inside or outside a stated
  geometry; which inputs it rested on and at what integrity; that the record is
  unaltered and signed. These are recomputable from raw inputs.
- It does **not** claim to detect prompt injection, nor to certify that a sensor
  told the truth. An `att` observation is treated as untrusted by construction;
  that is the safeguard, not a gap. The value is separating what a system
  *verified* from what it was merely *told*.

ÉTÈ Institute · Eternal Terra Ear · 永地耳 · www.ete.institute · partnership@ete.institute
