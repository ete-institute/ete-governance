"""
detector — perception adapter. Turns a frame into detections.

A detection is an ATTESTED observation: it is what a sensor/model reported, not
something the governance core derived and can recompute. So every box carries
grade = "att" and flows into the engine as untrusted evidence. That is the whole
point of the loop: perception can see, but it cannot self-certify.

Real path:   ultralytics YOLO if it is installed (`pip install ultralytics`).
Fallback:    a deterministic stub so the service runs with no model weights,
             seeded from the frame bytes so the same frame gives the same boxes.
"""
from __future__ import annotations
import hashlib, io
from typing import Optional

_YOLO = None
_YOLO_TRIED = False

def _try_yolo():
    global _YOLO, _YOLO_TRIED
    if _YOLO_TRIED:
        return _YOLO
    _YOLO_TRIED = True
    try:
        from ultralytics import YOLO  # noqa
        _YOLO = YOLO("yolov8n.pt")
    except Exception:
        _YOLO = None
    return _YOLO

_STUB_CLASSES = ["person", "car", "truck", "drone", "crane", "worker", "barrier", "vehicle"]

def detect(image_bytes: bytes, want: Optional[list] = None) -> dict:
    """Return {backend, detections:[{cls, conf, box:[x,y,w,h] in 0..1, grade:'att'}]}."""
    model = _try_yolo()
    if model is not None:
        try:
            from PIL import Image
            img = Image.open(io.BytesIO(image_bytes)).convert("RGB")
            W, H = img.size
            res = model.predict(img, verbose=False)[0]
            dets = []
            for b in res.boxes:
                x1, y1, x2, y2 = [float(v) for v in b.xyxy[0].tolist()]
                cls = res.names[int(b.cls[0])]
                dets.append({"cls": cls, "conf": round(float(b.conf[0]), 3),
                             "box": [x1 / W, y1 / H, (x2 - x1) / W, (y2 - y1) / H],
                             "grade": "att"})
            return {"backend": "yolov8n", "detections": dets}
        except Exception:
            pass

    # deterministic fallback
    seed = int(hashlib.sha256(image_bytes).hexdigest()[:8], 16)
    rng = seed
    def nxt():
        nonlocal rng
        rng = (1103515245 * rng + 12345) & 0x7FFFFFFF
        return rng / 0x7FFFFFFF
    n = 2 + int(nxt() * 3)
    dets = []
    for _ in range(n):
        w = 0.06 + nxt() * 0.12
        h = 0.08 + nxt() * 0.14
        x = nxt() * (1 - w)
        y = 0.25 + nxt() * (0.6 - h)
        cls = _STUB_CLASSES[int(nxt() * len(_STUB_CLASSES))]
        dets.append({"cls": cls, "conf": round(0.55 + nxt() * 0.4, 3),
                     "box": [round(x, 4), round(y, 4), round(w, 4), round(h, 4)], "grade": "att"})
    return {"backend": "stub", "detections": dets}
