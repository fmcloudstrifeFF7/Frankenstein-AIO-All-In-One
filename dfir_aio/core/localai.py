"""'Check with local AI': show each photo-scan hit at or above the minimum score to a local vision model
(Ollama, e.g. gemma3, qwen2.5vl, llava) with one narrow question, and record confirmed / rejected / unsure
with a one-line description. Nothing leaves the computer; nothing is deleted; detector scores are kept."""
from __future__ import annotations

import base64
import datetime as dt
import io
import json
import re
import sqlite3
import urllib.request
from pathlib import Path

from .config import settings

QUESTIONS = {
    "nudity": "Does this image show a nude or partly nude person, or sexual content?",
    "weapons": "Does this image show a weapon such as a gun, rifle, ammunition, or a knife held as a weapon?",
    "documents": "Is this a photo or scan of a document, receipt, invoice, form or letter?",
    "ids": "Does this image show an identity document such as an ID card, passport or driver's license?",
    "screenshots": "Is this image a screenshot of a phone or computer screen?",
    "cash": "Does this image show cash, banknotes, or bank / credit cards?",
    "drugs": "Does this image show illegal drugs, drug paraphernalia or drug packaging?",
    "vehicles": "Does this image show a vehicle or a vehicle license plate?",
    "maps": "Does this image show a map, a map app or navigation directions?",
    "children": "Does this image show a child (a person who appears to be under 18)?",
    "ai_generated": "Does this image look AI-generated or synthetic rather than a real photograph?",
}
PROMPT = ("You are assisting a digital forensic examiner. Look at the image and answer the question. "
          "Reply on one line: first exactly one word - YES, NO or UNSURE - then ' - ' and a neutral description of "
          "what the image shows in at most 15 words.\nQuestion: {q}")


def cfg() -> dict:
    return {"url": (settings.get("ollama_url") or "http://127.0.0.1:11434").rstrip("/"),
            "model": settings.get("ollama_model") or "gemma3:4b"}


def _post(url, body, timeout=180):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def test() -> dict:
    c = cfg()
    try:
        with urllib.request.urlopen(c["url"] + "/api/tags", timeout=12) as r:
            models = [m["name"] for m in json.loads(r.read()).get("models", [])]
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"Ollama isn't reachable at {c['url']} ({e}). Install it from ollama.com, make sure "
                f"it is running (the Ollama icon in the system tray), then try again.", "models": [], **c}
    if not models:
        return {"ok": False, "models": [], **c,
                "error": f"Ollama is running but has no models. Open a Command Prompt and run:  ollama pull {c['model']}"}
    match = c["model"] if c["model"] in models else next(
        (m for m in models if m.split(":")[0] == c["model"].split(":")[0]), None)
    if not match:
        return {"ok": False, "models": models, **c,
                "error": f"Model '{c['model']}' isn't installed in Ollama. Installed: {', '.join(models)}. "
                         f"Run:  ollama pull {c['model']}"}
    vision = _is_vision(c["url"], match)
    return {"ok": True, "models": models, "resolved_model": match, "vision": vision, **c,
            "error": "" if vision is not False else
            f"'{match}' is installed but does not look vision-capable; photo checks need a vision model "
            f"(e.g. gemma3, qwen2.5vl, llava, llama3.2-vision). AI Investigation (text) still works."}


def _is_vision(url: str, model: str):
    """Best-effort: True/False if the model reports image support, None if it can't be determined."""
    try:
        d = _post(url + "/api/show", {"model": model}, timeout=8)
    except Exception:  # noqa: BLE001
        return None
    blob = json.dumps(d).lower()
    caps = [str(x).lower() for x in (d.get("capabilities") or [])]
    if "vision" in caps or "clip" in blob or "vision" in blob or "mllama" in blob or "projector" in blob:
        return True
    fam = (d.get("details") or {}).get("families") or []
    if any(f and ("clip" in str(f).lower() or "vision" in str(f).lower()) for f in fam):
        return True
    return False


def _img_b64(path: Path) -> str:
    from PIL import Image, ImageOps
    with Image.open(path) as im:
        im = ImageOps.exif_transpose(im).convert("RGB")
        im.thumbnail((896, 896))
        buf = io.BytesIO()
        im.save(buf, "JPEG", quality=88)
    return base64.b64encode(buf.getvalue()).decode()


def parse(answer: str) -> tuple[str, str]:
    a = answer.strip().strip("*").strip()
    m = re.match(r"^\W*(YES|NO|UNSURE)\b\W*(.*)$", a, re.I | re.S)
    if not m:
        return "unsure", a[:200]
    v = {"yes": "confirmed", "no": "rejected", "unsure": "unsure"}[m.group(1).lower()]
    return v, m.group(2).strip().splitlines()[0][:200] if m.group(2).strip() else ""


def run(scan_dir: Path, media_dir: Path, checks: list[str], min_score: float, log, job=None, redo=False) -> dict:
    c = cfg()
    t = test()
    if not t["ok"]:
        raise RuntimeError(t.get("error") or f"Model {c['model']} isn't available in Ollama (ollama pull {c['model']}).")
    if t.get("vision") is False:
        raise RuntimeError(t.get("error") or f"{c['model']} is not vision-capable; pull a vision model such as "
                           "gemma3 or qwen2.5vl and set it in Settings → Local AI.")
    c["model"] = t.get("resolved_model") or c["model"]
    con = sqlite3.connect(scan_dir / "scan.db", timeout=60)
    con.execute("CREATE TABLE IF NOT EXISTS ai_check (item INTEGER, chk TEXT, verdict TEXT, answer TEXT, model TEXT, "
                "ts TEXT, PRIMARY KEY(item, chk))")
    q = ("SELECT s.item, s.chk, i.rel, i.kind, i.thumb FROM scores s JOIN items i ON i.id=s.item WHERE s.score>=? "
         f"AND s.chk IN ({','.join('?' * len(checks))})")
    if not redo:
        q += " AND NOT EXISTS (SELECT 1 FROM ai_check a WHERE a.item=s.item AND a.chk=s.chk)"
    hits = con.execute(q + " ORDER BY s.score DESC", [min_score, *checks]).fetchall()
    log.write(f"Local AI check with {c['model']}: {len(hits)} hits at or above {min_score:g}\n")
    counts = {"confirmed": 0, "rejected": 0, "unsure": 0}
    for k, (item, chk, rel, kind, thumb) in enumerate(hits, 1):
        if job is not None and getattr(job, "cancelled", False):
            break
        img = media_dir / rel if kind == "image" else scan_dir / thumb
        try:
            r = _post(c["url"] + "/api/generate", {"model": c["model"], "prompt": PROMPT.format(q=QUESTIONS.get(chk, chk)),
                                                   "images": [_img_b64(img)], "stream": False,
                                                   "options": {"temperature": 0}})
            verdict, desc = parse(r.get("response", ""))
        except Exception as e:  # noqa: BLE001
            log.write(f"[warn] {rel}: {e}\n")
            continue
        con.execute("INSERT OR REPLACE INTO ai_check VALUES(?,?,?,?,?,?)",
                    (item, chk, verdict, desc, c["model"], dt.datetime.now().isoformat(timespec="seconds")))
        counts[verdict] += 1
        if k % 10 == 0:
            con.commit()
            log.write(f"[ai check] {k}/{len(hits)}  ✓{counts['confirmed']} ✗{counts['rejected']} ?{counts['unsure']}\n")
            log.flush()
    con.commit()
    con.close()
    log.write(f"Local AI check finished: confirmed {counts['confirmed']}, rejected {counts['rejected']}, unsure {counts['unsure']}\n")
    return counts
