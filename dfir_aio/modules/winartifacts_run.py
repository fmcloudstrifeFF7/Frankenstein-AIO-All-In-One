"""Windows registry artifacts from a disk image: USB devices and installed programs.

Reads the file catalog to find the registry hives, materialises them, parses with core/winreg_parse, and writes
usb.jsonl and programs.jsonl for the importer. Runs in the app's own Python (python-registry is bundled).

  winartifacts_run.py --case <case root> --ev <id> --out <dir>
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dfir_aio.core import catalog, eventsessions, fsview, winreg_parse  # noqa: E402
from dfir_aio.core.case import Case  # noqa: E402


def _evtx_paths(case, ev, con, ev_id):
    """Materialise the Security .evtx logs so USB times can be cross-referenced with logon sessions."""
    rows = con.execute("SELECT node, name FROM files WHERE ev=? AND deleted=0 AND lower(name) LIKE '%security%.evtx' "
                       "ORDER BY length(path)", (ev_id,)).fetchall()
    paths = []
    for node, name in rows:
        try:
            paths.append(str(fsview.materialize(case, ev, node)))
        except Exception:  # noqa: BLE001
            continue
    return paths


def _find(con, ev_id):
    rows = con.execute(
        "SELECT ev, node, path, name FROM files WHERE ev=? AND deleted=0 AND size > 4096 "
        "AND lower(path) NOT LIKE '%regback%' AND lower(path) NOT LIKE '%systemprofile%' "
        "AND (upper(name) IN ('SYSTEM','SOFTWARE','SAM','NTUSER.DAT','AMCACHE.HVE') OR type='Registry hive') "
        "ORDER BY length(path)", (ev_id,)).fetchall()
    return [dict(r) for r in rows]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", required=True)
    ap.add_argument("--ev", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    case = Case(Path(a.case))
    ev = case.evidence(a.ev)
    con = catalog.connect(case)
    if not con:
        print("[winartifacts] no file catalog; run the file listing first", flush=True)
        return 0
    hives = _find(con, a.ev)
    # logon-session timeline from the Security event logs, for USB plug/remove cross-reference
    sessions = []
    if eventsessions.have_evtx():
        try:
            evtx_paths = _evtx_paths(case, ev, con, a.ev)
            if evtx_paths:
                sessions = eventsessions.build_sessions(evtx_paths)
                print(f"[winartifacts] {len(sessions)} interactive logon session(s) for USB cross-reference", flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"[winartifacts] session timeline unavailable: {e}", flush=True)
    con.close()
    paths = {"ntuser": {}}
    for h in hives:
        nm = (h["name"] or "").upper()
        try:
            local = str(fsview.materialize(case, ev, h["node"]))
        except Exception as e:  # noqa: BLE001
            print(f"[winartifacts] cannot read {h['path']}: {e}", flush=True)
            continue
        if nm == "SYSTEM" and "system" not in paths:
            paths["system"] = local
        elif nm == "SOFTWARE" and "software" not in paths:
            paths["software"] = local
        elif nm == "AMCACHE.HVE" and "amcache" not in paths:
            paths["amcache"] = local
        elif nm == "NTUSER.DAT":
            m = re.search(r"Users[\\/]+([^\\/]+)[\\/]+NTUSER", h["path"], re.I) or \
                re.search(r"Documents and Settings[\\/]+([^\\/]+)[\\/]+NTUSER", h["path"], re.I)
            user = m.group(1) if m else h["path"]
            paths["ntuser"][user] = local
    print(f"[winartifacts] hives: system={'system' in paths} software={'software' in paths} "
          f"amcache={'amcache' in paths} ntuser={len(paths['ntuser'])}", flush=True)
    reg = winreg_parse.open_hives(paths)

    usb = winreg_parse.parse_usb(reg["system"], reg["software"], reg["ntuser"])
    # cross-reference each connect/remove time with the logon session active then
    for r in usb:
        first = r.get("First connected") or r.get("Install (key written)")
        r["User at first connected"] = eventsessions.user_at(sessions, first) if sessions else ""
        r["User at last connected"] = eventsessions.user_at(sessions, r.get("Last connected")) if sessions else ""
        r["User at last removed"] = eventsessions.user_at(sessions, r.get("Last removed")) if sessions else ""
    with open(out / "usb.jsonl", "w", encoding="utf-8") as f:
        for r in usb:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"[winartifacts] {len(usb)} USB device(s)", flush=True)

    prog = winreg_parse.parse_installed(reg["software"], reg["ntuser"], reg["amcache"])
    with open(out / "programs.jsonl", "w", encoding="utf-8") as f:
        for r in prog:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"[winartifacts] {len(prog)} installed program(s)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
