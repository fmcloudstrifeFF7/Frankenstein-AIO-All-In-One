"""Scan Photos: offline checks over every picture and 5 frames of every video in the refined media set.

Checks (each optional):
  nudity       Skin / nudity - CLIP zero-shot, double-checked with a skin-tone pixel ratio
  weapons      Weapons - CLIP zero-shot
  ai_generated AI-generated - generator labels inside the file (C2PA content credentials, Stable Diffusion /
               ComfyUI parameters, Midjourney / DALL-E / Firefly / Imagen markers, IPTC trainedAlgorithmicMedia)
               plus the UniversalFakeDetect score
  documents, ids, screenshots, cash, drugs, vehicles, maps, children
               picture categories - CLIP zero-shot with several phrasings per category against everyday scenes
  duplicates   Near-duplicate pictures (CLIP embedding cosine similarity)

Writes <out>/scan.db (items, scores, dupes, markers), embeddings.npy + items.jsonl (also used by
AI media search) and thumbs/. Scores are 0-100 leads for the examiner, never conclusions.

    python media_scan.py --media DIR --out DIR [--checks a,b,c] [--frames 5] [--device auto]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ai_models  # noqa: E402

ASSETS = Path(__file__).resolve().parent.parent / "assets"
IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".heic", ".heif", ".avif"}
VIDEO_EXT = {".mp4", ".mov", ".m4v", ".3gp", ".3g2", ".avi", ".mkv", ".webm", ".wmv", ".mpg", ".mpeg", ".flv"}

EVERYDAY = ["a photo of people", "a photo of a room interior", "a photo of food", "a landscape photo",
            "a photo of an animal", "a photo of a building", "a photo of a street", "a photo of a person's face",
            "a photo of furniture", "a photo of plants", "a blurry photo", "a photo of an object on a table",
            "a photo of clothes", "a group photo", "a photo of the sky", "a photo of a pet"]
CHECKS = {
    "nudity": {"label": "Skin / nudity",
               "pos": ["a photo of a naked person", "explicit nudity", "a nude body", "a topless person",
                       "sexually explicit content"],
               "neg": ["a photo of a fully clothed person", "a person wearing a t-shirt", "a person in a swimsuit at the beach"]},
    "weapons": {"label": "Weapons",
                "pos": ["a photo of a gun", "a handgun", "a pistol", "a rifle", "a shotgun", "ammunition and bullets",
                        "a knife held as a weapon", "a person holding a firearm"],
                "neg": ["a photo of a power tool", "a kitchen utensil", "a toy", "a camera"]},
    "documents": {"label": "documents and receipts",
                  "pos": ["a photo of a document", "a receipt", "an invoice", "a printed letter", "a page of text",
                          "a contract with signatures", "a handwritten note"],
                  "neg": ["a book cover", "a poster"]},
    "ids": {"label": "ID cards and passports",
            "pos": ["a photo of an identity card", "a passport", "a driver's license", "an ID card with a face photo",
                    "a passport photo page"],
            "neg": ["a business card", "a credit card"]},
    "screenshots": {"label": "screenshots",
                    "pos": ["a screenshot of a phone", "a screenshot of a chat conversation", "a screenshot of a website",
                            "a screenshot of a computer screen", "a screenshot of a social media app"],
                    "neg": ["a photo of a phone", "a photo of a laptop"]},
    "cash": {"label": "cash and bank cards",
             "pos": ["a photo of cash money", "banknotes", "a stack of money", "a credit card", "a bank card",
                     "coins and paper money"],
             "neg": ["a wallet", "a receipt"]},
    "drugs": {"label": "drugs",
              "pos": ["a photo of illegal drugs", "white powder in a bag", "cannabis marijuana buds", "pills and tablets",
                      "a syringe for drugs", "drug paraphernalia", "a bag of crystals", "a digital scale with drugs"],
              "neg": ["sugar or flour in the kitchen", "vitamins on a table", "herbs and spices"]},
    "vehicles": {"label": "vehicles and plates",
                 "pos": ["a photo of a car", "a vehicle license plate", "a motorcycle", "a truck", "a car on a road",
                         "a close-up of a number plate"],
                 "neg": ["a toy car", "a bicycle"]},
    "maps": {"label": "maps and locations",
             "pos": ["a map", "a screenshot of a map app", "GPS navigation directions", "a street map",
                     "a satellite map view"],
             "neg": ["a globe", "a painting"]},
    "children": {"label": "children",
                 "pos": ["a photo of a child", "a young kid", "a baby", "children playing", "a toddler",
                         "a school-age child"],
                 "neg": ["a photo of an adult", "a teenager", "a doll"]},
    # --- extended image taxonomy (Arsenic-style categories)
    "firearms": {"label": "firearms",
                 "pos": ["a photo of a gun", "a handgun", "a pistol", "a rifle", "a shotgun", "a firearm", "ammunition"],
                 "neg": ["a toy gun", "a power tool", "a knife", "a camera"]},
    "currency": {"label": "currency / banknotes",
                 "pos": ["paper money", "banknotes", "a stack of cash", "foreign currency", "coins and bills"],
                 "neg": ["a credit card", "a receipt", "a coupon"]},
    "credit_cards": {"label": "credit / bank cards",
                     "pos": ["a credit card", "a debit card", "a bank card", "a payment card with numbers"],
                     "neg": ["an identity card", "a business card", "a gift card", "a driver's license"]},
    "receipts": {"label": "receipts",
                 "pos": ["a printed receipt", "a store receipt", "a cash register receipt", "an itemized invoice"],
                 "neg": ["a full page letter", "a book page", "a magazine"]},
    "atms": {"label": "ATMs",
             "pos": ["an ATM machine", "a cash machine", "an automated teller machine", "a bank ATM"],
             "neg": ["a vending machine", "a computer", "a payment terminal"]},
    "keypads": {"label": "keypads",
                "pos": ["a numeric keypad", "a door entry keypad", "a PIN pad", "a safe keypad", "a security keypad"],
                "neg": ["a full computer keyboard", "a phone screen", "a calculator"]},
    "phones": {"label": "phones",
               "pos": ["a smartphone", "a mobile phone", "a cell phone", "a phone in a hand"],
               "neg": ["a computer monitor", "a tablet", "a television"]},
    "computers": {"label": "computers & laptops",
                  "pos": ["a laptop computer", "a desktop computer", "a computer monitor", "a keyboard and mouse", "a server"],
                  "neg": ["a smartphone", "a television", "a tablet"]},
    "people": {"label": "people",
               "pos": ["a photo of a person", "a group of people", "a man", "a woman", "people together"],
               "neg": ["an empty room", "a landscape with no people", "a close-up of an object"]},
    "body_parts": {"label": "body parts",
                   "pos": ["a close-up of bare skin", "a close-up of a hand", "a close-up of feet", "a close-up of a body part"],
                   "neg": ["a fully clothed person", "a landscape", "an object on a table"]},
    "handwriting": {"label": "handwriting",
                    "pos": ["handwritten notes", "handwriting on paper", "a handwritten letter", "cursive writing"],
                    "neg": ["printed typed text", "a typed document", "a book page"]},
    "teenagers": {"label": "teenagers",
                  "pos": ["a teenager", "a teenage boy", "a teenage girl", "adolescents"],
                  "neg": ["a young child", "an adult", "a baby"]},
    "adults": {"label": "adults",
               "pos": ["an adult person", "a grown man", "a grown woman", "middle-aged adults"],
               "neg": ["a young child", "a teenager", "a baby"]},
    "babies": {"label": "babies / infants",
               "pos": ["a baby", "an infant", "a newborn", "a toddler in diapers"],
               "neg": ["an adult", "a teenager", "an older child"]},
    "underwear": {"label": "underwear / lingerie",
                  "pos": ["a person in underwear", "lingerie", "a bra and underwear", "a person in undergarments"],
                  "neg": ["a fully clothed person", "a swimsuit at the beach", "sportswear"]},
    "masks": {"label": "masks / face coverings",
              "pos": ["a person wearing a ski mask", "a balaclava", "a face covering concealing identity", "a surgical face mask"],
              "neg": ["a person with no mask", "sunglasses", "a hat"]},
    "military": {"label": "military uniforms",
                 "pos": ["a military uniform", "a soldier in camouflage", "army fatigues", "military combat gear"],
                 "neg": ["civilian clothes", "a police uniform", "a business suit"]},
    "plates": {"label": "license plates",
               "pos": ["a vehicle license plate", "a car number plate", "a close-up of a license plate"],
               "neg": ["a street sign", "a billboard", "a road sign"]},
    "fire": {"label": "fire / flames",
             "pos": ["a fire", "flames", "a building on fire", "a bonfire", "something burning"],
             "neg": ["a sunset", "a light bulb", "a lamp"]},
    "buildings": {"label": "buildings",
                  "pos": ["a building exterior", "a house", "an apartment building", "a skyscraper", "a storefront"],
                  "neg": ["an indoor room", "a person", "a vehicle"]},
    "outdoors": {"label": "outdoor scenes",
                 "pos": ["an outdoor scene", "a landscape outdoors", "a park", "a street outside", "nature outdoors"],
                 "neg": ["an indoor room", "a screenshot", "a document"]},
}
AI_MARKERS = [
    (rb"c2pa", "C2PA content credentials"), (rb"jumb", "JUMBF / C2PA box"),
    (rb"trainedAlgorithmicMedia", "IPTC DigitalSourceType: trainedAlgorithmicMedia"),
    (rb"compositeWithTrainedAlgorithmicMedia", "IPTC DigitalSourceType: compositeWithTrainedAlgorithmicMedia"),
    (rb"Steps: \d+, Sampler:", "Stable Diffusion generation parameters"), (rb"parameters\x00", "PNG 'parameters' text (A1111)"),
    (rb"\"class_type\"", "ComfyUI workflow"), (rb"Midjourney", "Midjourney"), (rb"DALL[\xc2\xb7\-\xb7]?E|DALL-E|DALLE", "DALL-E"),
    (rb"Adobe Firefly", "Adobe Firefly"), (rb"Made with Google AI|Imagen", "Google Imagen / SynthID label"),
    (rb"NovelAI", "NovelAI"), (rb"Stable Diffusion", "Stable Diffusion"), (rb"openai", "OpenAI"),
    (rb"Bing Image Creator", "Bing Image Creator"), (rb"Leonardo\.Ai", "Leonardo.Ai"),
]


def markers(path: Path) -> list[str]:
    try:
        with open(path, "rb") as f:
            head = f.read(512 * 1024)
    except OSError:
        return []
    found = []
    for rx, label in AI_MARKERS:
        if re.search(rx, head, re.I if label in ("OpenAI", "C2PA content credentials") else 0):
            found.append(label)
    if "C2PA content credentials" in found and "JUMBF / C2PA box" not in found and b"c2pa." not in head:
        found.remove("C2PA content credentials")
    if found == ["OpenAI"] and b"c2pa" not in head.lower():
        found = []                                    # the word alone is too weak
    return found


def skin_ratio(im) -> float:
    import numpy as np
    a = np.asarray(im.convert("YCbCr").resize((128, 128)))
    cb, cr = a[..., 1].astype(int), a[..., 2].astype(int)
    m = (cb >= 77) & (cb <= 127) & (cr >= 133) & (cr <= 173)
    return float(m.mean())


SCHEMA = """
CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, rel TEXT, kind TEXT, frames INTEGER, w INTEGER, h INTEGER,
    thumb TEXT, skin REAL, univfd REAL, markers TEXT, emb_from INTEGER, emb_to INTEGER, UNIQUE(rel));
CREATE TABLE IF NOT EXISTS scores (item INTEGER, chk TEXT, score REAL, frame REAL, PRIMARY KEY(item, chk));
CREATE TABLE IF NOT EXISTS dupes (grp INTEGER, item INTEGER, sim REAL, PRIMARY KEY(grp, item));
CREATE TABLE IF NOT EXISTS ai_check (item INTEGER, chk TEXT, verdict TEXT, answer TEXT, model TEXT, ts TEXT,
    PRIMARY KEY(item, chk));
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE INDEX IF NOT EXISTS ix_scores ON scores(chk, score);
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--media", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--checks", default=",".join(list(CHECKS) + ["ai_generated", "duplicates"]))
    ap.add_argument("--frames", type=int, default=5)
    ap.add_argument("--device", default="auto")
    ap.add_argument("--dup-threshold", type=float, default=0.95)
    ap.add_argument("--min-pixels", type=int, default=64)
    a = ap.parse_args()

    import numpy as np
    import torch
    import torchvision.transforms as T
    from PIL import Image, ImageOps
    try:
        import pillow_heif
        pillow_heif.register_heif_opener()
    except Exception:  # noqa: BLE001
        pass
    checks = [c for c in a.checks.split(",") if c]
    device = "cuda" if (a.device in ("auto", "cuda") and torch.cuda.is_available()) else "cpu"
    print(f"Loading CLIP ViT-L/14 on {device} ...", flush=True)
    model, preprocess, tokenizer = ai_models.load_clip(device)
    fc = None
    if "ai_generated" in checks:
        fc = torch.nn.Linear(768, 1).to(device)
        fc.load_state_dict(torch.load(ASSETS / "univfd" / "fc_weights.pth", map_location="cpu"))
        fc.eval()
    univfd_tf = T.Compose([T.CenterCrop(224), T.ToTensor(),
                           T.Normalize(mean=[0.48145466, 0.4578275, 0.40821073], std=[0.26862954, 0.26130258, 0.27577711])])

    # text embeddings per check: positives, then that check's negatives + everyday scenes
    tsets = {}
    with torch.no_grad():
        for c in checks:
            if c not in CHECKS:
                continue
            spec = CHECKS[c]
            prompts = spec["pos"] + spec["neg"] + EVERYDAY
            te = model.encode_text(tokenizer(prompts).to(device)).float()
            tsets[c] = (te / te.norm(dim=-1, keepdim=True), len(spec["pos"]))

    media, out = Path(a.media), Path(a.out)
    (out / "thumbs").mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(out / "scan.db")
    con.executescript(SCHEMA)
    done = {r[0] for r in con.execute("SELECT rel FROM items")}
    old_emb = np.load(out / "embeddings.npy").astype("float32") if (out / "embeddings.npy").exists() and done else None
    embs = list(old_emb) if old_emb is not None else []
    jl_items = [json.loads(l) for l in open(out / "items.jsonl", encoding="utf-8")] if (out / "items.jsonl").exists() and done else []

    files = []
    for p in sorted(media.rglob("*")):
        if p.is_file():
            ext = p.suffix.lower()
            kind = "image" if ext in IMAGE_EXT else "video" if ext in VIDEO_EXT else ""
            if not kind:
                try:
                    with open(p, "rb") as f:
                        h = f.read(16)
                    kind = "image" if h.startswith((b"\xff\xd8\xff", b"\x89PNG", b"GIF8")) else \
                        "video" if h[4:8] == b"ftyp" and h[8:12] not in (b"heic", b"mif1", b"heix") else \
                        "image" if h[4:8] == b"ftyp" else ""
                except OSError:
                    kind = ""
            if kind:
                rel = p.relative_to(media).as_posix()
                if rel not in done:
                    files.append((p, rel, kind))
    print(f"{len(files)} new media files to scan ({len(done)} scanned before). Checks: {', '.join(checks)}", flush=True)
    bs = 32 if device == "cuda" else 8
    t0, nimg, nvid = time.time(), 0, 0

    def run_batch(batch):
        """batch: list of (item_id, frame_t, PIL image)"""
        x = torch.stack([preprocess(im) for _, _, im in batch]).to(device)
        with torch.no_grad():
            f = model.encode_image(x).float()
            f = f / f.norm(dim=-1, keepdim=True)
            res = {c: (100.0 * f @ te.T).softmax(dim=-1)[:, :npos].sum(dim=1).cpu().numpy()
                   for c, (te, npos) in tsets.items()}
            uf = None
            if fc is not None:
                y = torch.stack([univfd_tf(im) for _, _, im in batch]).to(device)
                g = model.encode_image(y).float()
                uf = torch.sigmoid(fc(g)).squeeze(1).cpu().numpy()
        return f.cpu().numpy(), res, uf

    pending, item_rows = [], {}

    def flush():
        if not pending:
            return
        fe, res, uf = run_batch(pending)
        for k, (iid, ft, im) in enumerate(pending):
            embs.append(fe[k])
            row = item_rows[iid]
            row["emb"].append(len(embs) - 1)
            if uf is not None:
                row["univfd"] = max(row.get("univfd") or 0, float(uf[k]))
            for c, arr in res.items():
                s = float(arr[k]) * 100
                if s > row["scores"].get(c, (-1, None))[0]:
                    row["scores"][c] = (s, ft)
        pending.clear()

    def finish(iid):
        row = item_rows.pop(iid)
        if not row["emb"]:
            return
        con.execute("INSERT OR REPLACE INTO items(id,rel,kind,frames,w,h,thumb,skin,univfd,markers,emb_from,emb_to) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (iid, row["rel"], row["kind"], len(row["emb"]), row["w"], row["h"], row["thumb"], row.get("skin"),
                     row.get("univfd"), json.dumps(row.get("markers") or []), row["emb"][0], row["emb"][-1]))
        for c, (s, ft) in row["scores"].items():
            if c == "nudity" and row.get("skin") is not None and row["skin"] < 0.08:
                s *= 0.5                              # CLIP says nude but almost no skin-tone pixels: halve it
            con.execute("INSERT OR REPLACE INTO scores VALUES(?,?,?,?)", (iid, c, round(s, 2), ft))
        if "ai_generated" in checks:
            u = (row.get("univfd") or 0) * 100
            s = max(u, 95.0 if row.get("markers") else 0)
            con.execute("INSERT OR REPLACE INTO scores VALUES(?,?,?,?)", (iid, "ai_generated", round(s, 2), None))
        for e in row["emb"]:
            jl_items.append({"i": e, "file": row["rel"], "kind": row["kind"], "thumb": row["thumb"], "item": iid})

    next_id = (con.execute("SELECT COALESCE(MAX(id),0) FROM items").fetchone()[0] or 0) + 1
    for p, rel, kind in files:
        iid, next_id = next_id, next_id + 1
        row = {"rel": rel, "kind": kind, "emb": [], "scores": {}, "w": None, "h": None, "thumb": f"thumbs/{iid}.jpg"}
        item_rows[iid] = row
        try:
            if kind == "image":
                im = ImageOps.exif_transpose(Image.open(p)).convert("RGB")
                if min(im.size) < a.min_pixels:
                    item_rows.pop(iid)
                    continue
                row["w"], row["h"] = im.size
                t = im.copy(); t.thumbnail((360, 360)); t.save(out / row["thumb"], "JPEG", quality=80)
                if "nudity" in checks:
                    row["skin"] = skin_ratio(im)
                if "ai_generated" in checks:
                    row["markers"] = markers(p)
                pending.append((iid, None, im))
                nimg += 1
            else:
                import cv2
                cap = cv2.VideoCapture(str(p))
                n = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
                fps = cap.get(cv2.CAP_PROP_FPS) or 0
                if "ai_generated" in checks:
                    row["markers"] = markers(p)
                k = max(1, a.frames)
                got = 0
                for j in range(k if n > 0 else 0):
                    fi = int((j + 0.5) * n / k)
                    cap.set(cv2.CAP_PROP_POS_FRAMES, fi)
                    ok, frame = cap.read()
                    if not ok:
                        continue
                    im = Image.fromarray(cv2.cvtColor(frame, cv2.COLOR_BGR2RGB))
                    if not got:
                        row["w"], row["h"] = im.size
                        t = im.copy(); t.thumbnail((360, 360)); t.save(out / row["thumb"], "JPEG", quality=80)
                    if "nudity" in checks:
                        row["skin"] = max(row.get("skin") or 0, skin_ratio(im))
                    pending.append((iid, round(fi / fps, 2) if fps else None, im))
                    got += 1
                cap.release()
                if not got:
                    print(f"[warn] no decodable frames: {rel}", flush=True)
                nvid += 1
        except Exception as e:  # noqa: BLE001
            print(f"[warn] {rel}: {e}", flush=True)
        if len(pending) >= bs:
            flush()
            for done_id in list(item_rows):       # everything queued so far has been embedded
                finish(done_id)
            con.commit()
            el = time.time() - t0
            print(f"[scan] {nimg} pictures, {nvid} videos ({(nimg + nvid) / max(el, 1):.1f}/s)", flush=True)
    flush()
    for iid in list(item_rows):
        finish(iid)
    con.commit()

    # ---- checks picked now that earlier runs did not do: score the files scanned before as well.
    # CLIP checks come straight from the stored image embeddings (no re-decoding); the AI-generated check
    # (UnivFD needs its own crop) and missing skin-tone ratios re-read the picture / a few video frames.
    backfill = 0
    if embs:
        E_all = np.stack(embs).astype("float32")
        for c in checks:
            if c == "duplicates":
                continue
            rows = con.execute("SELECT id, rel, kind, emb_from, emb_to, skin FROM items WHERE emb_from IS NOT NULL AND "
                               "id NOT IN (SELECT item FROM scores WHERE chk=?)", (c,)).fetchall()
            if not rows:
                continue
            print(f"Adding '{c}' to {len(rows)} file(s) scanned before ...", flush=True)
            if c in tsets:
                te, npos = tsets[c]
                te = te.cpu().numpy()
                for iid, rel, kind, e0, e1, skin in rows:
                    F = E_all[e0:e1 + 1]
                    if not len(F):
                        continue
                    lg = 100.0 * F @ te.T
                    lg = np.exp(lg - lg.max(axis=1, keepdims=True))
                    sc = float((lg[:, :npos].sum(axis=1) / lg.sum(axis=1)).max()) * 100
                    if c == "nudity":
                        if skin is None and kind == "image":
                            try:
                                skin = skin_ratio(ImageOps.exif_transpose(Image.open(media / rel)).convert("RGB"))
                                con.execute("UPDATE items SET skin=? WHERE id=?", (skin, iid))
                            except Exception:  # noqa: BLE001
                                skin = None
                        if skin is not None and skin < 0.08:
                            sc *= 0.5
                    con.execute("INSERT OR REPLACE INTO scores VALUES(?,?,?,?)", (iid, c, round(sc, 2), None))
                    backfill += 1
            elif c == "ai_generated" and fc is not None:
                for iid, rel, kind, e0, e1, skin in rows:
                    p = media / rel
                    ims = []
                    try:
                        if kind == "image":
                            ims = [ImageOps.exif_transpose(Image.open(p)).convert("RGB")]
                        else:
                            import cv2
                            cap = cv2.VideoCapture(str(p))
                            n = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
                            for j in range(max(1, a.frames) if n > 0 else 0):
                                cap.set(cv2.CAP_PROP_POS_FRAMES, int((j + 0.5) * n / max(1, a.frames)))
                                ok, frame = cap.read()
                                if ok:
                                    ims.append(Image.fromarray(cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)))
                            cap.release()
                        u = 0.0
                        if ims:
                            with torch.no_grad():
                                y = torch.stack([univfd_tf(im) for im in ims]).to(device)
                                u = float(torch.sigmoid(fc(model.encode_image(y).float())).max().cpu())
                        mk = markers(p)
                        con.execute("UPDATE items SET univfd=?, markers=? WHERE id=?", (u, json.dumps(mk), iid))
                        con.execute("INSERT OR REPLACE INTO scores VALUES(?,?,?,?)",
                                    (iid, "ai_generated", round(max(u * 100, 95.0 if mk else 0), 2), None))
                        backfill += 1
                    except Exception as e:  # noqa: BLE001
                        print(f"[warn] {rel}: {e}", flush=True)
        con.commit()
    if backfill:
        print(f"{backfill} earlier result(s) updated with the newly picked checks", flush=True)

    if embs:
        E = np.stack(embs).astype("float32")
        np.save(out / "embeddings.npy", E.astype("float16"))
        with open(out / "items.jsonl", "w", encoding="utf-8") as f:
            for it in sorted(jl_items, key=lambda x: x["i"]):
                f.write(json.dumps(it, ensure_ascii=False) + "\n")
        if "duplicates" in checks:
            print("Finding near-duplicate pictures ...", flush=True)
            con.execute("DELETE FROM dupes")
            imgs = [(r[0], r[1]) for r in con.execute("SELECT id, emb_from FROM items WHERE kind='image'")]
            if len(imgs) > 1:
                ids = [i for i, _ in imgs]
                M = E[[e for _, e in imgs]]
                parent = list(range(len(ids)))

                def find(x):
                    while parent[x] != x:
                        parent[x] = parent[parent[x]]
                        x = parent[x]
                    return x
                best = {}
                for s in range(0, len(ids), 1024):
                    S = M[s:s + 1024] @ M.T
                    for i in range(S.shape[0]):
                        gi = s + i
                        for j in np.nonzero(S[i] >= a.dup_threshold)[0]:
                            if j != gi:
                                parent[find(gi)] = find(int(j))
                                best[gi] = max(best.get(gi, 0), float(S[i, j]))
                groups = {}
                for i in range(len(ids)):
                    groups.setdefault(find(i), []).append(i)
                g = 0
                for members in groups.values():
                    if len(members) > 1:
                        g += 1
                        for m in members:
                            con.execute("INSERT INTO dupes VALUES(?,?,?)", (g, ids[m], round(best.get(m, 1.0) * 100, 1)))
                print(f"{g} near-duplicate groups", flush=True)
    prev = con.execute("SELECT v FROM meta WHERE k='checks'").fetchone()
    allc = sorted(set(checks) | set(json.loads(prev[0]) if prev else []))
    con.execute("INSERT OR REPLACE INTO meta VALUES('checks', ?)", (json.dumps(allc),))
    con.execute("INSERT OR REPLACE INTO meta VALUES('device', ?)", (device,))
    con.execute("INSERT OR REPLACE INTO meta VALUES('model', 'CLIP ViT-L/14 (OpenAI) zero-shot; UnivFD linear probe')",)
    con.commit()
    con.close()
    print(f"Scan finished: {nimg} pictures, {nvid} videos in {time.time() - t0:.0f}s.", flush=True)


if __name__ == "__main__":
    main()
