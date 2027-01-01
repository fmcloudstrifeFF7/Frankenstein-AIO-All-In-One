"""YARA scan of every file. Output: yara_hits.jsonl  {file, rule, namespace, tags, meta, strings}"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from common import Progress, base_parser, entries, write_json


def compile_rules(path: str):
    import yara
    p = Path(path)
    files = {}
    if p.is_file():
        files[p.stem] = str(p)
    else:
        for f in sorted(p.rglob("*")):
            if f.suffix.lower() in (".yar", ".yara"):
                files[str(f.relative_to(p)).replace(os.sep, "_")] = str(f)
    if not files:
        print(f"[error] no .yar/.yara files in {path}")
        sys.exit(2)
    good, bad = {}, 0
    for ns, f in files.items():
        try:
            yara.compile(filepath=f)
            good[ns] = f
        except yara.Error as e:
            bad += 1
            print(f"[warn] skipping rule file {f}: {e}")
    print(f"Compiled {len(good)} rule files ({bad} skipped)", flush=True)
    return yara.compile(filepaths=good)


def main():
    ap = base_parser("yara scan")
    ap.add_argument("--rules", required=True)
    ap.add_argument("--max-mb", type=float, default=256)
    args = ap.parse_args()
    try:
        import yara  # noqa: F401
    except ImportError:
        print("[error] yara-python is not installed in the app environment")
        sys.exit(2)
    rules = compile_rules(args.rules)
    out = Path(args.out)
    max_bytes = int(args.max_mb * 1024 * 1024)
    hits = 0
    prog = Progress("yara")
    by_rule = {}
    with open(out / "yara_hits.jsonl", "w", encoding="utf-8") as fo:
        for e in entries(args):
            prog.tick(f"{hits} hits")
            if e.size > max_bytes:
                continue
            try:
                with e.open() as f:
                    data = f.read()
                matches = rules.match(data=data, timeout=60)
            except Exception as ex:
                print(f"[warn] {e.path}: {ex}")
                continue
            for m in matches:
                strs = []
                for s in getattr(m, "strings", [])[:10]:
                    try:   # yara-python >= 4.3
                        for inst in s.instances[:3]:
                            strs.append(f"{s.identifier}@{inst.offset}: {bytes(inst.matched_data[:48])!r}")
                    except AttributeError:
                        off, ident, dat = s
                        strs.append(f"{ident}@{off}: {dat[:48]!r}")
                fo.write(json.dumps({"file": e.path, "rule": m.rule, "namespace": m.namespace,
                                     "tags": ",".join(m.tags), "meta": json.dumps(m.meta, default=str),
                                     "strings": " | ".join(strs)}, ensure_ascii=False) + "\n")
                hits += 1
                by_rule[m.rule] = by_rule.get(m.rule, 0) + 1
    write_json(out / "summary.json", {"files_scanned": prog.n, "hits": hits, "by_rule": by_rule})
    prog.done(f"{hits} rule hits")


if __name__ == "__main__":
    main()
