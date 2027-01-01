"""Case summary report (single self-contained HTML file in <case>/exports)."""
from __future__ import annotations

import datetime as dt
import html
import os
from pathlib import Path

from .case import Case
from .config import APP_NAME, APP_VERSION
from . import modules


def _e(s) -> str:
    return html.escape("" if s is None else str(s))


def human(n) -> str:
    n = float(n or 0)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def build(case: Case) -> Path:
    info = case.info()
    ok, bad_id = case.verify_custody()
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    out = case.root / "exports" / f"case_report_{stamp}.html"
    ev_rows = "".join(
        f"<tr><td>{_e(e['id'])}</td><td>{_e(e['name'])}<div class=s>{_e(e['path'])}</div></td>"
        f"<td>{_e(e['details'].get('label') or e['type'])}</td><td>{human(e['size'])}</td>"
        f"<td class=h>{'<br>'.join(f'{k.upper()} {_e(e[k])}' for k in ('md5', 'sha1', 'sha256') if e[k]) or '—'}"
        f"<div class=s>{_e(e['hash_status'])}</div></td><td>{_e(e['source'])}{(' of ' + _e(e['parent'])) if e['parent'] else ''}"
        f"<div class=s>{_e(e['added'])}</div></td></tr>" for e in case.evidence_list())
    outs = modules.outputs_for(case)
    job_rows = ""
    for o in reversed(outs):
        link = ""
        if o["entry"]:
            link = f"<a href='{_e(Path(os.path.relpath(o['entry'], out.parent)).as_posix())}'>open report</a>"
        else:
            link = f"<a href='{_e(Path(os.path.relpath(o['outdir'], out.parent)).as_posix())}'>output folder</a>"
        job_rows += f"<tr><td>#{o['job']}</td><td>{_e(o['title'])}</td><td>{_e(o['ended'])}</td><td>{link}</td></tr>"
    cust = "".join(f"<tr><td>{_e(c['ts'])}</td><td>{_e(c['examiner'])}</td><td>{_e(c['action'])}</td>"
                   f"<td>{_e(c['detail'])}</td><td class=h>{_e(c['hash'][:16])}…</td></tr>"
                   for c in reversed(case.custody(5000)))
    chain = ("<span class=ok>INTACT — every entry's hash chains to the previous one</span>" if ok else
             f"<span class=bad>BROKEN at entry {bad_id} — the log was altered</span>")
    doc = f"""<!doctype html><html><head><meta charset=utf-8><title>Case report {_e(info.get('number'))}</title>
<style>body{{font:14px/1.45 Segoe UI,system-ui,sans-serif;margin:32px;color:#14201a}}h1{{margin:0}}
h2{{border-bottom:2px solid #1f7a4d;padding-bottom:4px;margin-top:32px}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccd6d0;padding:6px 8px;vertical-align:top;text-align:left}}th{{background:#eef4f0}}
.s{{color:#5c6b63;font-size:12px}}.h{{font-family:Consolas,monospace;font-size:12px;word-break:break-all}}
.ok{{color:#1f7a4d;font-weight:600}}.bad{{color:#b3261e;font-weight:600}}dl{{display:grid;grid-template-columns:180px 1fr;gap:4px 12px}}
dt{{color:#5c6b63}}</style></head><body>
<h1>Case report</h1><div class=s>Generated {_e(dt.datetime.now().astimezone().isoformat(timespec='seconds'))} by {_e(APP_NAME)} {APP_VERSION}</div>
<h2>Case</h2><dl><dt>Name</dt><dd>{_e(info.get('name'))}</dd><dt>Case number</dt><dd>{_e(info.get('number'))}</dd>
<dt>Examiner</dt><dd>{_e(info.get('examiner'))}</dd><dt>Agency</dt><dd>{_e(info.get('agency'))}</dd>
<dt>Description</dt><dd>{_e(info.get('description'))}</dd><dt>Created</dt><dd>{_e(info.get('created'))}</dd>
<dt>Case folder</dt><dd>{_e(info.get('path'))}</dd></dl>
<h2>Evidence</h2><table><tr><th>ID</th><th>Item</th><th>Type</th><th>Size</th><th>Hashes</th><th>Source</th></tr>{ev_rows}</table>
<h2>Analysis runs</h2><table><tr><th>Job</th><th>Module</th><th>Finished</th><th>Output</th></tr>{job_rows or '<tr><td colspan=4>None</td></tr>'}</table>
<h2>Chain of custody</h2><p>Log integrity: {chain}</p>
<table><tr><th>Time</th><th>Examiner</th><th>Action</th><th>Detail</th><th>Entry hash</th></tr>{cust}</table>
</body></html>"""
    out.write_text(doc, "utf-8")
    case.log("REPORT GENERATED", str(out))
    return out
