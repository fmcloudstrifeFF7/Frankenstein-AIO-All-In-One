"""Read text out of recovered DOCUMENTS (Word, Excel, PowerPoint, CSV, text, RTF), offline, stdlib only.

These are documents recovered from the original extraction (the file catalog), carrying their real device
paths - not anything the parser generated. Office formats (.docx/.xlsx/.pptx) are OPC zip packages whose text
lives in XML, so they're read with zipfile + xml.etree; no third-party libraries are needed.

Input:  --list JSONL with {"key","path","kind":"doc","ext","display",...} lines (extra fields pass through).
Output: <out>/docs.jsonl, one line per item that has text: {..., "text", "chars"}.

    python doc_text_run.py --list items.jsonl --out DIR [--max-chars 200000]
"""
from __future__ import annotations

import argparse
import csv as _csv
import io
import json
import re
import sys
import time
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET


def _localname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xml_text(data: bytes, want: set, sep="\n") -> str:
    """Collect the text of every element whose local tag name is in `want`, in document order."""
    out = []
    try:
        for _ev, el in ET.iterparse(io.BytesIO(data), events=("end",)):
            if _localname(el.tag) in want and el.text:
                out.append(el.text)
            el.clear()
    except ET.ParseError:
        pass
    return sep.join(out)


def _docx(path: str) -> str:
    with zipfile.ZipFile(path) as z:
        parts = [n for n in z.namelist() if n == "word/document.xml"
                 or (n.startswith("word/") and (n.startswith("word/header") or n.startswith("word/footer")) and n.endswith(".xml"))]
        return "\n".join(_xml_text(z.read(n), {"t"}) for n in parts if n in z.namelist())


def _pptx(path: str) -> str:
    with zipfile.ZipFile(path) as z:
        slides = sorted(n for n in z.namelist() if re.match(r"ppt/slides/slide\d+\.xml$", n))
        notes = sorted(n for n in z.namelist() if re.match(r"ppt/notesSlides/notesSlide\d+\.xml$", n))
        return "\n".join(_xml_text(z.read(n), {"t"}) for n in slides + notes)


def _xlsx(path: str, max_cells=50000) -> str:
    with zipfile.ZipFile(path) as z:
        shared = []
        if "xl/sharedStrings.xml" in z.namelist():
            # each <si> is one shared string (possibly several <t> runs)
            try:
                for _ev, el in ET.iterparse(io.BytesIO(z.read("xl/sharedStrings.xml")), events=("end",)):
                    if _localname(el.tag) == "si":
                        shared.append("".join(t.text or "" for t in el.iter() if _localname(t.tag) == "t"))
                        el.clear()
            except ET.ParseError:
                pass
        out, cells = [], 0
        for n in sorted(x for x in z.namelist() if re.match(r"xl/worksheets/sheet\d+\.xml$", x)):
            try:
                for _ev, c in ET.iterparse(io.BytesIO(z.read(n)), events=("end",)):
                    if _localname(c.tag) != "c":
                        continue
                    t = c.get("t")
                    v = next((e.text for e in c if _localname(e.tag) == "v"), None)
                    txt = next((e.text for e in c if _localname(e.tag) == "is"), None)
                    if t == "s" and v is not None and v.isdigit() and int(v) < len(shared):
                        out.append(shared[int(v)])
                    elif v:
                        out.append(v)
                    elif txt:
                        out.append(txt)
                    c.clear()
                    cells += 1
                    if cells >= max_cells:
                        break
            except ET.ParseError:
                pass
            if cells >= max_cells:
                break
        return " ".join(x for x in out if x and x.strip())


def _rtf(path: str) -> str:
    raw = Path(path).read_bytes().decode("latin-1", "replace")
    raw = re.sub(r"\\'[0-9a-fA-F]{2}", " ", raw)            # hex-escaped bytes
    raw = re.sub(r"\\[a-zA-Z]+-?\d* ?", " ", raw)           # control words
    raw = re.sub(r"[{}]", " ", raw).replace("\\*", " ")
    return re.sub(r"[ \t]{2,}", " ", raw).strip()


def _plain(path: str, limit: int) -> str:
    data = Path(path).read_bytes()[: limit * 4]
    for enc in ("utf-8", "utf-16", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", "replace")


def _csvlike(path: str, limit: int) -> str:
    text = _plain(path, limit)
    try:
        rows = list(_csv.reader(io.StringIO(text)))
        return "\n".join("\t".join(c for c in r) for r in rows)
    except (_csv.Error, ValueError):
        return text


def extract(path: str, ext: str, limit: int) -> str:
    ext = (ext or "").lower().lstrip(".")
    try:
        if ext == "docx":
            return _docx(path)
        if ext == "pptx":
            return _pptx(path)
        if ext == "xlsx":
            return _xlsx(path)
        if ext == "rtf":
            return _rtf(path)
        if ext in ("csv", "tsv"):
            return _csvlike(path, limit)
        if ext in ("txt", "log", "text"):
            return _plain(path, limit)
    except (zipfile.BadZipFile, OSError, KeyError):
        return ""
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-chars", type=int, default=200000)
    ap.add_argument("--min-chars", type=int, default=3)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    res_path = out / "docs.jsonl"
    done = set()
    if res_path.exists():
        for line in open(res_path, encoding="utf-8"):
            try:
                done.add(json.loads(line)["key"])
            except (ValueError, KeyError):
                pass
    dn_path = out / "docs_done.txt"
    with open(dn_path, "a+", encoding="utf-8") as dn:
        dn.seek(0)
        done |= {x.strip() for x in dn if x.strip()}
    items = [json.loads(l) for l in open(a.list, encoding="utf-8") if l.strip()]
    items = [i for i in items if i["key"] not in done]
    print(f"Documents: {len(items)} to read", flush=True)
    t0, n_text = time.time(), 0
    with open(res_path, "a", encoding="utf-8") as fo, open(dn_path, "a", encoding="utf-8") as dn:
        for k, it in enumerate(items, 1):
            text = ""
            try:
                text = extract(it["path"], it.get("ext", ""), a.max_chars)
            except Exception as e:  # noqa: BLE001
                print(f"[warn] {it.get('display') or it['path']}: {e}", flush=True)
            text = (text or "").strip()
            if len(text) > a.max_chars:
                text = text[: a.max_chars] + "\n[...truncated...]"
            if len(text) >= a.min_chars:
                fo.write(json.dumps({**it, "text": text, "chars": len(text)}, ensure_ascii=False) + "\n")
                fo.flush()
                n_text += 1
            dn.write(it["key"] + "\n")
            if k % 50 == 0:
                print(f"[docs] {k}/{len(items)} read, {n_text} with text ({k / max(time.time() - t0, 1):.1f}/s)", flush=True)
    print(f"Documents finished: {len(items)} read, {n_text} contained text, {time.time() - t0:.0f}s", flush=True)


if __name__ == "__main__":
    main()
