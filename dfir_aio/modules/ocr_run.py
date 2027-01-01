"""Read text in pictures and PDFs (OCR), offline.

* Pictures: RapidOCR (PaddleOCR models on ONNX Runtime; Apache-2.0; the models ship inside the package).
* PDFs: the PDF's own text layer (pypdfium2) and, for pages without one (scans), OCR of the rendered page.

Input: --list JSONL with {"key", "path", "kind": "image"|"pdf", ...} lines (extra fields are passed through).
Output: <out>/ocr.jsonl, one line per item that has text: {..., "text", "pages": [{"page", "method", "text"}]}

    python ocr_run.py --list items.jsonl --out DIR [--max-pages 50] [--min-chars 3]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--results", default="ocr.jsonl", help="output filename within --out")
    ap.add_argument("--done", default="ocr_done.txt", help="done-keys filename within --out")
    ap.add_argument("--max-pages", type=int, default=50)
    ap.add_argument("--min-chars", type=int, default=3)
    ap.add_argument("--min-score", type=float, default=0.5)
    a = ap.parse_args()
    try:
        from rapidocr_onnxruntime import RapidOCR
    except ImportError:
        print("[error] The OCR engine isn't installed. Tools → AI models → Update installs it.", flush=True)
        sys.exit(2)
    import numpy as np
    from PIL import Image, ImageOps
    try:
        import pillow_heif
        pillow_heif.register_heif_opener()
    except Exception:  # noqa: BLE001
        pass
    engine = RapidOCR()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    done = set()
    res_path = out / a.results
    done_path = out / a.done
    if res_path.exists():
        for line in open(res_path, encoding="utf-8"):
            try:
                done.add(json.loads(line)["key"])
            except (ValueError, KeyError):
                pass
    with open(done_path, "a+", encoding="utf-8") as dn:
        dn.seek(0)
        done |= {x.strip() for x in dn if x.strip()}
    items = [json.loads(l) for l in open(a.list, encoding="utf-8") if l.strip()]
    items = [i for i in items if i["key"] not in done]
    print(f"OCR: {len(items)} items to read", flush=True)

    def ocr_image(im) -> str:
        im = ImageOps.exif_transpose(im).convert("RGB")
        if max(im.size) > 2400:
            im.thumbnail((2400, 2400))
        result, _ = engine(np.asarray(im)[:, :, ::-1])
        if not result:
            return ""
        lines = []
        for box, text, score in sorted(result, key=lambda r: (round(min(p[1] for p in r[0]) / 12), min(p[0] for p in r[0]))):
            if float(score) >= a.min_score:
                lines.append(text)
        return "\n".join(lines)

    t0, n_text = time.time(), 0
    with open(res_path, "a", encoding="utf-8") as fo, open(done_path, "a", encoding="utf-8") as dn:
        for k, it in enumerate(items, 1):
            pages = []
            try:
                if it["kind"] == "pdf":
                    import pypdfium2 as pdfium
                    pdf = pdfium.PdfDocument(it["path"])
                    for i in range(min(len(pdf), a.max_pages)):
                        page = pdf[i]
                        txt = page.get_textpage().get_text_range() or ""
                        if len(txt.strip()) >= 20:
                            pages.append({"page": i + 1, "method": "text layer", "text": txt.strip()})
                        else:
                            im = page.render(scale=2.0).to_pil()
                            t = ocr_image(im)
                            if t.strip():
                                pages.append({"page": i + 1, "method": "OCR", "text": t.strip()})
                    pdf.close()
                else:
                    with Image.open(it["path"]) as im:
                        if min(im.size) >= 32:
                            t = ocr_image(im)
                            if t.strip():
                                pages.append({"page": 1, "method": "OCR", "text": t.strip()})
            except Exception as e:  # noqa: BLE001
                print(f"[warn] {it.get('display') or it['path']}: {e}", flush=True)
            text = "\n\n".join(p["text"] for p in pages)
            if len(text.strip()) >= a.min_chars:
                fo.write(json.dumps({**it, "text": text, "pages": pages}, ensure_ascii=False) + "\n")
                fo.flush()
                n_text += 1
            dn.write(it["key"] + "\n")
            if k % 25 == 0:
                el = time.time() - t0
                print(f"[ocr] {k}/{len(items)} read, {n_text} with text ({k / max(el, 1):.1f}/s)", flush=True)
    print(f"OCR finished: {len(items)} read, {n_text} contained text, {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
