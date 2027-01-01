"""File inventory: path, size, modified time, detected type, hashes, extension mismatch.
Output: inventory.jsonl and inventory.csv, summary.json."""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import os
from collections import Counter
from pathlib import Path

from common import EXT_FOR, Progress, base_parser, entries, media_kind, sniff, write_json


def main():
    ap = base_parser("file inventory")
    ap.add_argument("--hash", action="store_true")
    args = ap.parse_args()
    out = Path(args.out)
    types, kinds = Counter(), Counter()
    mismatches = 0
    total_bytes = 0
    prog = Progress("inventory")
    fields = ["path", "size", "modified_utc", "detected_type", "media", "ext_mismatch", "md5", "sha256"]
    with open(out / "inventory.jsonl", "w", encoding="utf-8") as fj, \
            open(out / "inventory.csv", "w", encoding="utf-8-sig", newline="") as fc:
        w = csv.DictWriter(fc, fieldnames=fields)
        w.writeheader()
        for e in entries(args):
            prog.tick()
            rec = {"path": e.path, "size": e.size,
                   "modified_utc": dt.datetime.fromtimestamp(e.mtime, dt.timezone.utc).isoformat(timespec="seconds")
                   if e.mtime else "", "detected_type": "", "media": "", "ext_mismatch": False, "md5": "", "sha256": ""}
            try:
                with e.open() as f:
                    head = f.read(64)
                    md5 = hashlib.md5(head) if args.hash else None
                    sha = hashlib.sha256(head) if args.hash else None
                    if args.hash:
                        for chunk in iter(lambda: f.read(1024 * 1024), b""):
                            md5.update(chunk)
                            sha.update(chunk)
                        rec["md5"], rec["sha256"] = md5.hexdigest(), sha.hexdigest()
                t = sniff(head)
                rec["detected_type"] = t
                rec["media"] = media_kind(e.path, head)
                ext = os.path.splitext(e.path)[1].lower()
                if t in EXT_FOR and ext not in EXT_FOR[t] and ext:
                    rec["ext_mismatch"] = True
                    mismatches += 1
            except Exception as ex:
                rec["detected_type"] = f"unreadable: {ex}"
            types[rec["detected_type"] or "other"] += 1
            if rec["media"]:
                kinds[rec["media"]] += 1
            total_bytes += e.size
            fj.write(json.dumps(rec, ensure_ascii=False) + "\n")
            w.writerow(rec)
    write_json(out / "summary.json", {"files": prog.n, "bytes": total_bytes, "by_type": dict(types.most_common()),
                                      "media": dict(kinds), "extension_mismatches": mismatches})
    prog.done(f"{mismatches} extension mismatches")


if __name__ == "__main__":
    main()
