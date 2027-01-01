"""Hindsight (Ryan Benson) browser forensics on a disk image or extracted file set.

Pulls Chromium-family browser profiles (Chrome, Edge, Brave, Chromium, Vivaldi) out of the evidence
using the file catalog, then runs Hindsight for the artifacts Dissect does not cover: Local / Session
Storage, Preferences, extension detail and the unified web-activity timeline. Writes one JSONL per
browser+user for the importer. Run the Sleuth Kit file listing first so the profiles are catalogued.

  hindsight_run.py --case <root> --ev <id> --out <dir> [--tz UTC]
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dfir_aio.core import catalog, fsview  # noqa: E402
from dfir_aio.core.case import Case  # noqa: E402

FAMILIES = [
    (re.compile(r"Google[\\/]+Chrome[\\/]+User Data", re.I), "Chrome"),
    (re.compile(r"Microsoft[\\/]+Edge[\\/]+User Data", re.I), "Edge"),
    (re.compile(r"BraveSoftware[\\/]+Brave-Browser[\\/]+User Data", re.I), "Brave"),
    (re.compile(r"Vivaldi[\\/]+User Data", re.I), "Vivaldi"),
    (re.compile(r"(?<![A-Za-z])Chromium[\\/]+User Data", re.I), "Chromium"),
]
# directories that are large and that Hindsight does not need -> never materialise
SKIP = re.compile(r"[\\/](Cache|Code Cache|GPUCache|GrShaderCache|ShaderCache|DawnCache|DawnGraphiteCache|"
                  r"DawnWebGPUCache|Service Worker|component_crx_cache|Crashpad|Safe Browsing|"
                  r"segmentation_platform|BudgetDatabase|blob_storage|CacheStorage|GCM Store|"
                  r"optimization_guide|AutofillStates|PnaclTranslationCache)([\\/]|$)", re.I)
MAX_FILE = 300 * 1024 * 1024
MAX_TOTAL = 4 * 1024 * 1024 * 1024


def family_of(path):
    for rx, fam in FAMILIES:
        if rx.search(path):
            return fam
    return None


def user_of(path):
    m = (re.search(r"Users[\\/]+([^\\/]+)[\\/]", path, re.I)
         or re.search(r"Documents and Settings[\\/]+([^\\/]+)[\\/]", path, re.I))
    return re.sub(r"[^A-Za-z0-9_.-]", "_", m.group(1)) if m else "user"


def find_files(con, ev_id):
    rows = con.execute(
        "SELECT node, path, name, size FROM files WHERE ev=? AND deleted=0 "
        "AND size IS NOT NULL AND size > 0 AND lower(path) LIKE '%user data%' "
        "ORDER BY path", (ev_id,)).fetchall()
    return [dict(r) for r in rows]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", required=True)
    ap.add_argument("--ev", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--tz", default="UTC")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    try:
        from pyhindsight.analysis import AnalysisSession  # noqa: F401
        from pyhindsight.utils import parse_timezone  # noqa: F401
    except Exception as e:  # noqa: BLE001
        print(f"[hindsight] pyhindsight is not available in this build: {e}", flush=True)
        return 1

    case = Case(Path(a.case))
    ev = case.evidence(a.ev)
    con = catalog.connect(case)
    if not con:
        print("[hindsight] no file catalog; run the Sleuth Kit file listing first", flush=True)
        return 1
    files = find_files(con, a.ev)
    con.close()

    dest_root = out / "_profiles"
    groups = {}
    total = 0
    pulled = 0
    for f in files:
        p = (f["path"] or "").replace("/", "\\")
        fam = family_of(p)
        if not fam:
            continue
        i = p.lower().find("user data")
        if i < 0:
            continue
        rel = p[i:]  # "User Data\..."
        if SKIP.search("\\" + rel):
            continue
        if (f["size"] or 0) > MAX_FILE:
            continue
        key = f"{fam}_{user_of(p)}"
        base = dest_root / key
        target = base / rel.replace("\\", "/")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            local = fsview.materialize(case, ev, f["node"])
            shutil.copy2(local, target)
        except Exception:  # noqa: BLE001
            continue
        total += (f["size"] or 0)
        pulled += 1
        groups[key] = base
        if total > MAX_TOTAL:
            print("[hindsight] size cap reached; stopping extraction", flush=True)
            break

    if not groups:
        print("[hindsight] no Chromium-family browser profiles found in the catalog", flush=True)
        return 0
    print(f"[hindsight] extracted {pulled} file(s) across {len(groups)} browser profile set(s)", flush=True)

    from pyhindsight.analysis import AnalysisSession
    from pyhindsight.utils import parse_timezone
    tz = parse_timezone(a.tz) or parse_timezone("UTC")
    emitted = 0
    for key, base in groups.items():
        try:
            s = AnalysisSession()
            s.input_path = str(base)
            s.output_name = str(out / f"hindsight_{key}")
            s.selected_output_format = "jsonl"
            s.available_output_formats = ["sqlite", "jsonl", "xlsx"]
            s.timezone = tz
            s.no_copy = True
            profs = s.find_browser_profiles(str(base), warn=False)
            if not profs:
                continue
            if not s.run():
                print(f"[hindsight] {key}: run failed ({getattr(s, 'fatal_error', '')})", flush=True)
                continue
            s.generate_jsonl(s.output_name + ".jsonl")
            emitted += 1
            print(f"[hindsight] {key}: {len(profs)} profile(s) -> hindsight_{key}.jsonl", flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"[hindsight] {key} failed: {e}", flush=True)
    print(f"[hindsight] wrote {emitted} JSONL file(s)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
