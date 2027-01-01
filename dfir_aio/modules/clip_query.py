"""Long-running CLIP query server (one per app session) so the model loads only once.

Protocol: one JSON request per line on stdin, one JSON reply per line on stdout.
  {"op":"text","text":"handgun on a table","dirs":["...run folder..."],"k":200}
  {"op":"similar","dir":"...","i":12,"dirs":[...],"k":200}
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def main():
    device_pref = sys.argv[1] if len(sys.argv) > 1 else "auto"
    import numpy as np
    import torch
    import open_clip
    device = "cuda" if (device_pref in ("auto", "cuda") and torch.cuda.is_available()) else "cpu"
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import ai_models
    model, _, tok = ai_models.load_clip(device)
    cache = {}

    def load(d):
        p = Path(d) / "embeddings.npy"
        key = (str(p), p.stat().st_mtime if p.exists() else 0)
        if key not in cache:
            if not p.exists():
                cache[key] = (None, [])
            else:
                items = [json.loads(l) for l in open(Path(d) / "items.jsonl", encoding="utf-8")]
                cache[key] = (np.load(p).astype("float32"), items)
        return cache[key]

    print(json.dumps({"ready": True, "device": device}), flush=True)
    for line in sys.stdin:
        try:
            req = json.loads(line)
            k = int(req.get("k", 200))
            if req["op"] == "text":
                with torch.no_grad():
                    q = model.encode_text(tok([req["text"]]).to(device)).float()
                q = (q / q.norm(dim=-1, keepdim=True)).cpu().numpy()[0]
            else:
                emb, _ = load(req["dir"])
                q = emb[int(req["i"])]
            res = []
            for d in req["dirs"]:
                emb, items = load(d)
                if emb is None:
                    continue
                s = emb @ q
                top = np.argsort(-s)[:k]
                for j in top:
                    it = dict(items[j])
                    it.update(score=round(float(s[j]), 4), dir=d)
                    res.append(it)
            res.sort(key=lambda x: -x["score"])
            print(json.dumps({"ok": True, "results": res[:k]}, ensure_ascii=False), flush=True)
        except Exception as e:
            print(json.dumps({"ok": False, "error": str(e)}), flush=True)


if __name__ == "__main__":
    main()
