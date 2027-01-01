"""Run Crush's own format parsers (Apache-2.0, kalink0/crush-forensics) headless and print the result as JSON.

Executed with the Python of the Crush engine environment that DFIR-AIO installs (Tools > Crush engine).

  crush_bridge.py <file> [--parser "<Display name>"] [--password X]    parse one file
  crush_bridge.py --list <file>                                         parsers that accept the file
  crush_bridge.py --blob <file> [--offset N --length N]                  decode a byte blob (bplist / protobuf / NSKeyedArchive...)
"""
from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime as dt
import json
import sys
import traceback
from pathlib import Path

MAX_ROWS = 2000
MAX_STR = 20000
MAX_DEPTH = 14
MAX_ITEMS = 3000


def _issue(v):
    try:
        return str(v)
    except Exception:
        return repr(v)


def ser(v, depth=0):
    """Generic, size-capped JSON serialisation of whatever a Crush parser returned."""
    if depth > MAX_DEPTH:
        return "…"
    if v is None or isinstance(v, (bool, int, float)):
        if isinstance(v, float) and (v != v or v in (float("inf"), float("-inf"))):
            return str(v)
        return v
    if isinstance(v, str):
        return v if len(v) <= MAX_STR else v[:MAX_STR] + f"… (+{len(v) - MAX_STR} chars)"
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        return {"__bytes__": len(b), "hex": b[:512].hex(" "), "text": b[:512].decode("utf-8", "replace")}
    if isinstance(v, (dt.datetime, dt.date, dt.time)):
        return v.isoformat()
    if type(v).__name__ in ("ParseIssue",):
        return _issue(v)
    if dataclasses.is_dataclass(v) and not isinstance(v, type):
        return {"__type__": type(v).__name__, **{f.name: ser(getattr(v, f.name), depth + 1)
                                                  for f in dataclasses.fields(v)}}
    if isinstance(v, dict):
        out = {}
        for i, (k, x) in enumerate(v.items()):
            if i >= MAX_ITEMS:
                out["…"] = f"{len(v) - MAX_ITEMS} more"
                break
            ks = str(k)
            if ks.startswith("__") and ks not in ("__db_path",):
                continue                                 # Crush-internal helpers (cell locators, Qt objects)
            out[ks] = ser(x, depth + 1)
        return out
    if isinstance(v, (list, tuple, set, frozenset)):
        seq = list(v)
        lim = MAX_ROWS if depth <= 3 else MAX_ITEMS
        out = [ser(x, depth + 1) for x in seq[:lim]]
        if len(seq) > lim:
            out.append({"__truncated__": len(seq) - lim})
        return out
    if hasattr(v, "to_dict") and callable(v.to_dict):
        try:
            return ser(v.to_dict(), depth + 1)
        except Exception:
            pass
    if hasattr(v, "__dict__") and not callable(v):
        d = {k: x for k, x in vars(v).items() if not k.startswith("_") and not callable(x)}
        if d:
            return {"__type__": type(v).__name__, **{k: ser(x, depth + 1) for k, x in list(d.items())[:MAX_ITEMS]}}
    return str(v)[:MAX_STR]


def tables_from(data):
    """Find table-shaped structures (columns + rows) anywhere near the top of the result."""
    found = []

    def visit(name, v, depth):
        if depth > 4 or len(found) > 400:
            return
        if isinstance(v, dict):
            cols = v.get("columns") or v.get("headers") or v.get("fields")
            rows = v.get("rows") if "rows" in v else v.get("records") if isinstance(v.get("records"), list) else None
            if isinstance(cols, (list, tuple)) and isinstance(rows, (list, tuple)):
                found.append({"name": name or "table", "columns": [str(c) for c in cols], "rows": rows[:MAX_ROWS],
                              "total": len(rows), **({"extra": {k: v[k] for k in v if k not in ("columns", "rows", "headers",
                                                                                                  "fields", "records")
                                                                 and not str(k).startswith("__")}})})
                return
            for k, x in v.items():
                if not str(k).startswith("__"):
                    visit(f"{name}/{k}" if name else str(k), x, depth + 1)
        elif isinstance(v, (list, tuple)) and v and all(isinstance(r, dict) for r in v[:50]):
            cols = []
            for r in v[:200]:
                for k in r:
                    if k not in cols and not str(k).startswith("__"):
                        cols.append(k)
            found.append({"name": name or "records", "columns": [str(c) for c in cols],
                          "rows": [[r.get(c) for c in cols] for r in v[:MAX_ROWS]], "total": len(v)})
    visit("", data, 0)
    return found


def open_local(path: Path):
    from crush.core.vfs import DirectoryVFS
    vfs = DirectoryVFS(path.parent)
    root = vfs.root()

    def find(n):
        for c in n.children or []:
            if c.name == path.name and not c.is_dir:
                return c
        return None
    node = find(root)
    if node is None:
        for attr in ("node_for", "get", "lookup", "find"):
            fn = getattr(vfs, attr, None)
            if callable(fn):
                try:
                    node = fn("/" + path.name)
                    if node:
                        break
                except Exception:
                    pass
    if node is None:
        raise SystemExit(json.dumps({"error": f"Crush could not open {path.name}"}))
    return vfs, node


def _printable(b: bytes, minlen=4) -> str:
    out, cur = [], []
    for ch in b.decode("latin-1"):
        if 32 <= ord(ch) < 127:
            cur.append(ch)
        else:
            if len(cur) >= minlen:
                out.append("".join(cur))
            cur = []
    if len(cur) >= minlen:
        out.append("".join(cur))
    return " | ".join(out)[:2000]


def recover(path: Path):
    """Crush's SQLite recovery: rows carved from freed pages, freeblocks and unallocated gaps."""
    from crush.core import sqlite_freeblocks, sqlite_freelist, sqlite_unallocated
    with open(path, "rb") as f:
        hdr = f.read(100)
    if not hdr.startswith(b"SQLite format 3\x00"):
        print(json.dumps({"error": "Not a SQLite database"}))
        return
    ps = int.from_bytes(hdr[16:18], "big")
    ps = 65536 if ps == 1 else ps
    wal_pages = None
    wal = path.with_name(path.name + "-wal")
    if wal.exists():
        try:
            from crush.core import sqlite_wal
            wal_pages = sqlite_wal.build_wal_page_overlay(wal.read_bytes(), ps)
        except Exception:
            wal_pages = None
    problems = []
    tables = []
    try:
        carved = sqlite_freelist.carve_freelist_rows(path, ps, wal_pages=wal_pages, problems=problems)
        rows = []
        for page in carved:
            for rowid, values in page.get("rows", []):
                vals = [ser(v) for v in (values or [])]
                rows.append([page.get("page"), page.get("kind"), rowid] + [json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else v for v in vals])
        width = max((len(r) for r in rows), default=3)
        tables.append({"name": "Rows carved from freed pages (freelist)",
                       "columns": ["page", "kind", "rowid"] + [f"col{i}" for i in range(1, width - 2)],
                       "rows": [r + [None] * (width - len(r)) for r in rows][:MAX_ROWS], "total": len(rows)})
    except Exception as e:
        problems.append(f"freelist: {e}")
    for name, fn in (("Freeblocks (deleted cell remnants)", sqlite_freeblocks.scan_database_freeblocks),
                     ("Unallocated space in pages", sqlite_unallocated.scan_database_unallocated)):
        try:
            res = fn(path, ps, wal_pages=wal_pages, problems=problems)
            rows = [[r.get("page"), r.get("offset"), r.get("size"), _printable(r.get("data") or b""),
                     (r.get("data") or b"")[:96].hex(" ")] for r in res if r.get("data") and any(r["data"])]
            tables.append({"name": name, "columns": ["page", "offset", "size", "strings", "hex (first 96 bytes)"],
                           "rows": rows[:MAX_ROWS], "total": len(rows)})
        except Exception as e:
            problems.append(f"{name}: {e}")
    print(json.dumps({"parser": "Crush SQLite recovery", "viewer": "table", "page_size": ps, "wal": bool(wal_pages),
                      "tables": tables, "problems": [_issue(p) for p in problems][:50],
                      "metadata": {"Page size": ps, "WAL overlay": "yes" if wal_pages else "no"}}, ensure_ascii=False,
                     default=str))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--parser", default="")
    ap.add_argument("--password", default=None)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--recover", action="store_true", help="SQLite deleted-record recovery")
    args = ap.parse_args()
    if args.recover:
        return recover(Path(args.file).resolve())

    import crush.parsers  # noqa: F401  (registers every parser)
    from crush.core.registry import ParserRegistry

    path = Path(args.file).resolve()
    vfs, node = open_local(path)
    everyone = ParserRegistry._parsers
    cands = ParserRegistry.candidates(node, vfs)
    if args.list:
        print(json.dumps({"candidates": [p.DISPLAY_NAME for p in cands],
                          "all": [p.DISPLAY_NAME for p in everyone]}))
        return
    if args.parser:
        parser = next((p for p in everyone if p.DISPLAY_NAME == args.parser), None)
        if parser is None:
            print(json.dumps({"error": f"No Crush parser named {args.parser}"}))
            return
    else:
        parser = cands[0] if cands else None
    if parser is None:
        print(json.dumps({"error": "No Crush parser accepts this file."}))
        return
    try:
        if args.password is not None and getattr(parser, "SUPPORTS_PASSWORD", False):
            res = parser.parse(node, vfs, password=args.password)
        else:
            res = parser.parse(node, vfs)
    except Exception as e:
        print(json.dumps({"error": f"{parser.DISPLAY_NAME}: {e}", "trace": traceback.format_exc()[-3000:],
                          "candidates": [p.DISPLAY_NAME for p in cands]}))
        return
    data = ser(res.data)
    out = {
        "parser": parser.DISPLAY_NAME,
        "viewer": res.viewer_type,
        "metadata": {str(k): _issue(v) if not isinstance(v, (str, int, float)) else v for k, v in (res.metadata or {}).items()},
        "candidates": [p.DISPLAY_NAME for p in cands],
        "all_parsers": [p.DISPLAY_NAME for p in everyone],
        "sub_nodes": [getattr(n, "path", str(n)) for n in (res.sub_nodes or [])][:500],
        "hints": ser(res.viewer_hints or {}),
        "text_index": (res.text_index or "")[:200000],
    }
    if res.viewer_type in ("table", "leveldb", "realm", "mmkv", "log", "multi_log"):
        out["tables"] = tables_from(res.data)
    if res.viewer_type == "hex" and isinstance(res.data, (bytes, bytearray)):
        out["data"] = {"__bytes__": len(res.data), "hex_b64": base64.b64encode(bytes(res.data[:65536])).decode()}
    else:
        out["data"] = data
    sys.stdout.write(json.dumps(out, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
