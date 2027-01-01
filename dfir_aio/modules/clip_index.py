"""Index images and video frames with CLIP ViT-L/14 and score them with UnivFD.

* Search embedding: OpenAI CLIP ViT-L/14 image embedding (standard CLIP preprocessing), L2-normalised.
* AI-generated score: UnivFD (Ojha, Li & Lee, CVPR 2023) - a linear probe on the frozen CLIP ViT-L/14
  embedding, using the authors' released weights (MIT). Preprocessing follows the authors' evaluation
  code: centre-crop 224x224 at native resolution, CLIP normalisation. Higher = more likely synthetic.
  It was trained on ProGAN images and generalises imperfectly to newer generators: treat as a lead only.
* Auto-tags: zero-shot CLIP similarity against the examiner's category prompts.

Outputs (in --out): items.jsonl, embeddings.npy (float16), meta.json, thumbs/*.jpg
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from common import IMAGE_EXT, VIDEO_EXT, Progress, base_parser, entries, materialize, sniff, write_json

ASSETS = Path(__file__).resolve().parent.parent / "assets"


def load_image(path):
    from PIL import Image, ImageOps
    im = Image.open(path)
    im = ImageOps.exif_transpose(im)
    return im.convert("RGB")


def main():
    ap = base_parser("CLIP image index")
    ap.add_argument("--cache", required=True)
    ap.add_argument("--frames", type=int, default=4)
    ap.add_argument("--device", default="auto")
    ap.add_argument("--tags", default="")
    ap.add_argument("--min-pixels", type=int, default=96)
    ap.add_argument("--batch", type=int, default=0)
    args = ap.parse_args()

    import numpy as np
    import torch
    import ai_models
    import torchvision.transforms as T
    from PIL import Image
    try:
        import pillow_heif
        pillow_heif.register_heif_opener()
    except Exception:
        pass

    device = "cuda" if (args.device in ("auto", "cuda") and torch.cuda.is_available()) else "cpu"
    print(f"Loading CLIP ViT-L/14 on {device} ...", flush=True)
    model, preprocess, tokenizer = ai_models.load_clip(device)

    fc = torch.nn.Linear(768, 1).to(device)
    sd = torch.load(ASSETS / "univfd" / "fc_weights.pth", map_location="cpu")
    fc.load_state_dict(sd)
    fc.eval()
    univfd_tf = T.Compose([T.CenterCrop(224), T.ToTensor(),
                           T.Normalize(mean=[0.48145466, 0.4578275, 0.40821073],
                                       std=[0.26862954, 0.26130258, 0.27577711])])

    tags = [t.strip() for t in args.tags.split(";") if t.strip()]
    tag_emb = None
    if tags:
        with torch.no_grad():
            te = model.encode_text(tokenizer(tags).to(device)).float()
            tag_emb = te / te.norm(dim=-1, keepdim=True)

    out = Path(args.out)
    thumbs = out / "thumbs"
    thumbs.mkdir(exist_ok=True)
    cache = Path(args.cache)
    bs = args.batch or (32 if device == "cuda" else 8)

    items, embs = [], []
    pending = []     # (meta, PIL image)

    def flush():
        if not pending:
            return
        a = torch.stack([preprocess(im) for _, im in pending]).to(device)
        b = torch.stack([univfd_tf(im) for _, im in pending]).to(device)
        with torch.no_grad():
            fa = model.encode_image(a).float()
            fb = model.encode_image(b).float()
            ai = torch.sigmoid(fc(fb)).squeeze(1).cpu().numpy()
            fa_n = fa / fa.norm(dim=-1, keepdim=True)
            tag_p = None
            if tag_emb is not None:
                tag_p = (100.0 * fa_n @ tag_emb.T).softmax(dim=-1).cpu().numpy()
        fa_n = fa_n.cpu().numpy().astype("float16")
        for k, (meta, im) in enumerate(pending):
            idx = len(items)
            th = thumbs / f"{idx}.jpg"
            try:
                t = im.copy()
                t.thumbnail((320, 320))
                t.save(th, "JPEG", quality=80)
            except Exception:
                pass
            meta.update(i=idx, thumb=f"thumbs/{idx}.jpg", ai_score=round(float(ai[k]), 4))
            if tag_p is not None:
                order = tag_p[k].argsort()[::-1][:2]
                meta["tags"] = [[tags[j], round(float(tag_p[k][j]), 3)] for j in order]
            items.append(meta)
            embs.append(fa_n[k])
        pending.clear()

    prog = Progress("clip")
    n_img = n_vid = 0
    for e in entries(args):
        ext = os.path.splitext(e.path)[1].lower()
        kind = "image" if ext in IMAGE_EXT else "video" if ext in VIDEO_EXT else ""
        if not kind and not ext and e.size > 2048:
            try:
                with e.open() as f:
                    t = sniff(f.read(32))
                kind = "image" if t in ("jpeg", "png", "heic", "gif", "webp") else "video" if t in ("mp4", "mov", "3gp") else ""
            except Exception:
                kind = ""
        if not kind or e.size < 1024:
            continue
        prog.tick(f"{len(items)} indexed")
        try:
            p = materialize(e, cache)
        except Exception as ex:
            print(f"[warn] {e.path}: {ex}")
            continue
        if kind == "image":
            try:
                im = load_image(p)
            except Exception as ex:
                print(f"[warn] not a readable image {e.path}: {ex}")
                continue
            if min(im.size) < args.min_pixels:
                continue
            pending.append(({"file": e.path, "kind": "image", "w": im.size[0], "h": im.size[1], "real": e.real}, im))
            n_img += 1
        else:
            import cv2
            cap = cv2.VideoCapture(p)
            n = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
            fps = cap.get(cv2.CAP_PROP_FPS) or 0
            if n <= 0:
                cap.release()
                continue
            k = max(1, args.frames)
            for j in range(k):
                fi = int((j + 0.5) * n / k)
                cap.set(cv2.CAP_PROP_POS_FRAMES, fi)
                ok, frame = cap.read()
                if not ok:
                    continue
                im = Image.fromarray(cv2.cvtColor(frame, cv2.COLOR_BGR2RGB))
                pending.append(({"file": e.path, "kind": "video", "real": e.real, "t": round(fi / fps, 2) if fps else None,
                                 "w": im.size[0], "h": im.size[1]}, im))
            cap.release()
            n_vid += 1
        if len(pending) >= bs:
            flush()
    flush()

    with open(out / "items.jsonl", "w", encoding="utf-8") as f:
        for it in items:
            f.write(json.dumps(it, ensure_ascii=False) + "\n")
    if embs:
        np.save(out / "embeddings.npy", np.stack(embs))
    flagged = sum(1 for it in items if it["ai_score"] >= 0.5)
    write_json(out / "meta.json", {"model": "CLIP ViT-L/14 (OpenAI)", "ai_model": "UnivFD linear probe",
                                   "items": len(items), "images": n_img, "videos": n_vid, "tags": tags,
                                   "ai_flagged": flagged, "device": device})
    prog.done(f"{n_img} images, {n_vid} videos, {len(items)} index entries, {flagged} scored >= 0.5 AI")


if __name__ == "__main__":
    main()
