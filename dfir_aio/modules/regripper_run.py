"""RegRipper (Harlan Carvey) registry analysis on a disk image.

Finds the registry hives in the file catalog, materialises each one, runs rip.exe with the matching
profile, and writes per-hive text reports plus a combined report.html for the Tool reports view.

  regripper_run.py --case <case root> --ev <id> --out <dir> --bin <path to rip.exe>

Run the Sleuth Kit file listing first so the hives are in the catalog.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dfir_aio.core import catalog, fsview  # noqa: E402
from dfir_aio.core.case import Case  # noqa: E402

NOWIN = 0x08000000 if os.name == "nt" else 0

# hive file name -> (RegRipper profile, is a per-user hive)
PROFILES = {
    "SYSTEM": ("system", False),
    "SOFTWARE": ("software", False),
    "SAM": ("sam", False),
    "SECURITY": ("security", False),
    "NTUSER.DAT": ("ntuser", True),
    "USRCLASS.DAT": ("usrclass", True),
    "AMCACHE.HVE": ("amcache", False),
    "SYSCACHE.HVE": ("syscache", False),
}


def _find(con, ev_id):
    rows = con.execute(
        "SELECT ev, node, path, name FROM files WHERE ev=? AND deleted=0 AND size > 4096 "
        "AND lower(path) NOT LIKE '%regback%' AND lower(path) NOT LIKE '%systemprofile%' "
        "AND upper(name) IN "
        "('SYSTEM','SOFTWARE','SAM','SECURITY','NTUSER.DAT','USRCLASS.DAT','AMCACHE.HVE','SYSCACHE.HVE') "
        "ORDER BY length(path)", (ev_id,)).fetchall()
    return [dict(r) for r in rows]


def _user(path):
    m = (re.search(r"Users[\\/]+([^\\/]+)[\\/]", path, re.I)
         or re.search(r"Documents and Settings[\\/]+([^\\/]+)[\\/]", path, re.I))
    return m.group(1) if m else None


def run_rip(rip, hive, profile, dest):
    argv = [rip, "-r", hive, "-f", profile]
    print("$ " + " ".join(argv), flush=True)
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=NOWIN)
    except Exception as e:  # noqa: BLE001
        print(f"[rip -f {profile}] could not run: {e}", flush=True)
        return 1, ""
    txt = p.stdout.decode("utf-8", "replace")
    dest.write_text(txt, encoding="utf-8")
    print(f"[rip -f {profile}] exit {p.returncode}, {len(txt.splitlines())} lines -> {dest.name}", flush=True)
    return p.returncode, txt


_LAUNCH = re.compile(r"^Launching\s+(\S+?)\s+v\.?\s*([\w.]+)\s*$", re.I)
_TS = re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:Z|\s*[+-]\d{2}:?\d{2})?"
                 r"|(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\w{3}\s+\d{1,2}\s[\d:]{8}\s\d{4}(?:\s+Z)?")
_DESC = re.compile(r"\s*\((?:System|Software|SAM|Security|NTUSER|USRCLASS|All|Amcache)\)\s*(.+)", re.I)


def parse_report(txt, hive, profile, user, detail_cap=20000):
    """Split one hive's rip.exe output into one record per plugin, so each finding lands as a
    row in the results browser with the plugin's own output kept in a Detail column below it."""
    recs = []
    if not txt:
        return recs
    blocks, name, cur = [], None, []
    for ln in txt.splitlines():
        m = _LAUNCH.match(ln.strip())
        if m:
            if name is not None or cur:
                blocks.append((name, cur))
            name, cur = m.group(1), []
        else:
            cur.append(ln)
    if name is not None or cur:
        blocks.append((name, cur))
    if len(blocks) == 1 and blocks[0][0] is None:
        blocks = [(f"{profile} (profile output)", blocks[0][1])]
    for nm, body in blocks:
        text = "\n".join(body).strip("\n")
        if not text.strip():
            continue
        if nm is None:
            if re.search(r"(?i)^\s*rip\b", text) or len([l for l in body if l.strip()]) <= 2:
                continue  # just the "Rip v.3.0" banner before the first plugin
            nm = f"{profile} (header)"
        desc = ""
        for b in body[:4]:
            mm = _DESC.match(b)
            if mm:
                desc = mm.group(1).strip()
                break
        mt = _TS.search(text)
        detail = text if len(text) <= detail_cap else text[:detail_cap] + "\n... [truncated; see report.html]"
        rec = {"plugin": nm, "description": desc, "time": mt.group(0).strip() if mt else "",
               "lines": len(body), "hive": hive, "profile": profile, "detail": detail}
        if user:
            rec["user"] = user
        recs.append(rec)
    return recs


def build_html(out: Path, reports, ev):
    def esc(s):
        return html.escape(s or "")
    nav = "".join(f'<li><a href="#{i}">{esc(t)}</a> '
                  f'<span class="n">{len(txt.splitlines())} lines</span></li>'
                  for i, (t, _f, txt) in enumerate(reports))
    body = "".join(
        f'<section id="{i}"><h2>{esc(t)}</h2>'
        f'<div class="meta">profile: <code>{esc(f)}</code></div>'
        f'<pre>{esc(txt) or "(no output)"}</pre></section>'
        for i, (t, f, txt) in enumerate(reports))
    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>RegRipper report</title><style>
body{{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#0f1216;color:#d7dbe0}}
header{{padding:16px 22px;background:#161b22;border-bottom:1px solid #2a3139}}
h1{{margin:0;font-size:18px}} .sub{{color:#8b949e;font-size:12px;margin-top:4px}}
.wrap{{display:flex;gap:0;align-items:flex-start}}
nav{{position:sticky;top:0;width:260px;max-height:100vh;overflow:auto;padding:14px 16px;background:#11151a;border-right:1px solid #2a3139}}
nav ul{{list-style:none;margin:0;padding:0}} nav li{{margin:6px 0}}
nav a{{color:#58a6ff;text-decoration:none}} nav .n{{color:#6e7681;font-size:11px}}
main{{flex:1;padding:18px 24px;min-width:0}}
section{{margin-bottom:28px}} h2{{font-size:15px;border-bottom:1px solid #2a3139;padding-bottom:6px}}
.meta{{color:#8b949e;font-size:12px;margin:4px 0 8px}} code{{color:#e3b341}}
pre{{white-space:pre-wrap;word-break:break-word;background:#0b0e12;border:1px solid #2a3139;border-radius:6px;padding:12px;font:12px/1.45 Consolas,monospace;overflow:auto}}
</style></head><body>
<header><h1>RegRipper &mdash; registry plugin report</h1>
<div class="sub">{esc(ev.get('name',''))} &middot; {len(reports)} hive(s) &middot; RegRipper 3.0 by Harlan Carvey</div></header>
<div class="wrap"><nav><ul>{nav}</ul></nav><main>{body}</main></div>
</body></html>"""
    (out / "report.html").write_text(doc, encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", required=True)
    ap.add_argument("--ev", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--bin", required=True)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    if not Path(a.bin).exists():
        print(f"[regripper] rip.exe not found at {a.bin} - set its path on the Tools page", flush=True)
        return 1
    case = Case(Path(a.case))
    ev = case.evidence(a.ev)
    con = catalog.connect(case)
    if not con:
        print("[regripper] no file catalog; run the Sleuth Kit file listing first", flush=True)
        return 1
    hives = _find(con, a.ev)
    con.close()
    reports = []
    records = []
    seen = set()
    for h in hives:
        nm = (h["name"] or "").upper()
        prof = PROFILES.get(nm)
        if not prof:
            continue
        profile, is_user = prof
        if not is_user and profile in seen:
            continue
        try:
            local = str(fsview.materialize(case, ev, h["node"]))
        except Exception as e:  # noqa: BLE001
            print(f"[regripper] cannot read {h['path']}: {e}", flush=True)
            continue
        if is_user:
            u = _user(h["path"]) or f"user{len(reports)}"
            label = f"{profile}_{re.sub(r'[^A-Za-z0-9_.-]', '_', u)}"
            title = f"{nm}  ({u})"
            user_name = u
        else:
            seen.add(profile)
            label = profile
            title = nm
            user_name = ""
        rc, txt = run_rip(a.bin, local, profile, out / f"{label}.txt")
        reports.append((title, profile, txt))
        records.extend(parse_report(txt, nm, profile, user_name))
    if not reports:
        print("[regripper] no registry hives found in the catalog", flush=True)
        build_html(out, [], ev)
        return 0
    build_html(out, reports, ev)
    (out / "regripper.jsonl").write_text(
        "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), encoding="utf-8")
    print(f"[regripper] {len(reports)} hive report(s), {len(records)} finding(s); "
          f"report.html + regripper.jsonl written", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
