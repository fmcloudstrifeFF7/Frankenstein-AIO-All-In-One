"""Keyword / regex search across every file in an evidence item.

Searches raw bytes so it also finds text inside databases, plists, logs and slack in files.
Each term is searched as UTF-8 and as UTF-16LE (common on Windows and in SQLite/NSKeyedArchiver data).
Output: hits.jsonl  {file, offset, encoding, term, context}
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from common import Progress, base_parser, entries, write_json

CHUNK = 4 * 1024 * 1024
OVERLAP = 4096
MAX_HITS_PER_FILE = 200
MAX_HITS = 200000


def compile_terms(terms, regex: bool, case: bool):
    flags = 0 if case else re.IGNORECASE
    pats = []
    for t in terms:
        if regex:
            # regexes are compiled for UTF-8 bytes; UTF-16 variant only for plain literals
            pats.append((t, "utf-8", re.compile(t.encode("utf-8"), flags)))
        else:
            pats.append((t, "utf-8", re.compile(re.escape(t.encode("utf-8")), flags)))
            u16 = t.encode("utf-16-le")
            if not case:
                # case-insensitive UTF-16: build [Aa]\x00 per character
                parts = []
                for ch in t:
                    lo, up = ch.lower().encode("utf-16-le"), ch.upper().encode("utf-16-le")
                    parts.append(re.escape(lo) if lo == up else f"(?:{re.escape(lo).decode('latin-1')}|{re.escape(up).decode('latin-1')})".encode("latin-1"))
                pats.append((t, "utf-16le", re.compile(b"".join(parts))))
            else:
                pats.append((t, "utf-16le", re.compile(re.escape(u16))))
    return pats


def context(buf: bytes, start: int, end: int, enc: str) -> str:
    a, b = max(0, start - 80), min(len(buf), end + 80)
    if enc == "utf-16le":
        a -= a % 2
        if (start - a) % 2:
            a += 1
        s = buf[a:b].decode("utf-16-le", "replace")
    else:
        s = buf[a:b].decode("utf-8", "replace")
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f�]+", "·", s).replace("\n", " ⏎ ")


def main():
    ap = base_parser("keyword search")
    ap.add_argument("--terms-file", required=True)
    ap.add_argument("--regex", action="store_true")
    ap.add_argument("--case", action="store_true")
    ap.add_argument("--max-mb", type=float, default=256)
    args = ap.parse_args()
    out = Path(args.out)
    terms = json.loads(Path(args.terms_file).read_text("utf-8"))
    try:
        pats = compile_terms(terms, args.regex, args.case)
    except re.error as e:
        print(f"[error] invalid regular expression: {e}")
        sys.exit(2)
    print(f"Searching for {len(terms)} term(s): {terms}", flush=True)
    max_bytes = int(args.max_mb * 1024 * 1024)
    total = 0
    files_hit = 0
    skipped = 0
    per_term = {t: 0 for t in terms}
    prog = Progress("search")
    with open(out / "hits.jsonl", "w", encoding="utf-8") as fo:
        for e in entries(args):
            prog.tick(f"{total} hits")
            if e.size > max_bytes:
                skipped += 1
                continue
            try:
                f = e.open()
            except Exception as ex:
                print(f"[warn] cannot open {e.path}: {ex}")
                continue
            hits_here = 0
            pos = 0
            tail = b""
            seen = set()
            try:
                while hits_here < MAX_HITS_PER_FILE:
                    chunk = f.read(CHUNK)
                    if not chunk:
                        break
                    buf = tail + chunk
                    base = pos - len(tail)
                    for term, enc, rx in pats:
                        for m in rx.finditer(buf):
                            off = base + m.start()
                            if (off, enc) in seen:
                                continue
                            seen.add((off, enc))
                            fo.write(json.dumps({"term": term, "context": context(buf, m.start(), m.end(), enc), "file": e.path,
                                                 "match": m.group(0).decode("utf-16-le" if enc == "utf-16le" else "utf-8", "replace"),
                                                 "encoding": enc, "offset": off},
                                                ensure_ascii=False) + "\n")
                            hits_here += 1
                            total += 1
                            per_term[term] = per_term.get(term, 0) + 1
                            if hits_here >= MAX_HITS_PER_FILE:
                                break
                    pos += len(chunk)
                    tail = buf[-OVERLAP:]
            except Exception as ex:
                print(f"[warn] error reading {e.path}: {ex}")
            finally:
                try:
                    f.close()
                except Exception:
                    pass
            if hits_here:
                files_hit += 1
            if total >= MAX_HITS:
                print("[warn] hit limit reached; narrow the search terms")
                break
    write_json(out / "summary.json", {"terms": terms, "hits": total, "files_with_hits": files_hit,
                                      "files_scanned": prog.n, "skipped_large": skipped, "per_term": per_term})
    prog.done(f"{total} hits in {files_hit} files ({skipped} files over the size limit skipped)")


if __name__ == "__main__":
    main()
