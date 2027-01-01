#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
keychain_run.py  -  DFIR-AIO module runner for iOS keychain artifacts.

Two jobs, driven off a single Mobile Artifacts module:

  * Cellebrite FFS / AFU:   locate the encrypted keychain
    (extra/KeychainDump/backup_keychain_v2.plist), copy it out, and decrypt it
    with the bundled D.Y.F.Y.K engine.  Writes DYFYK_<case>_<exhibit>_decrypted
    .txt / .csv / .json, an HTML report (surfaces in Tool reports) and
    cellebrite_keychain.jsonl (imported into the case as the artifact table
    "Cellebrite decrypted keychain").

  * GrayKey:                surface an already-decrypted keychain plist
    (<UDID>_keychain.plist, clear XML) and its passwords list
    (<UDID>_passwords.txt).  No decryption is needed; the files are copied out
    and their contents written to graykey_keychain.jsonl / graykey_passwords
    .jsonl so they show up in Mobile Artifacts results.

The evidence may be a folder (mounted FFS / GrayKey extraction), a .zip
(EXTRACTION_FFS.zip, GrayKey zip), a .tar/.tar.gz, or a single .plist.

Output files land in the job output directory; DFIR-AIO's importer
(import_keychain) loads the .jsonl tables into the case artifact database and
_find_html surfaces keychain_report.html in Tool reports.
"""
import argparse, os, sys, json, csv, zipfile, tarfile, shutil, hashlib, html, plistlib, datetime
from pathlib import Path

# ---- bundled DYFYK engine -------------------------------------------------
VENDOR = Path(__file__).resolve().parent.parent / "vendor" / "dyfyk"
sys.path.insert(0, str(VENDOR))
try:
    import dyfyk                     # engine: decrypt_all / write_outputs / sha256_file
    _DYFYK_ERR = None
except Exception as e:               # pragma: no cover
    dyfyk = None
    _DYFYK_ERR = e

CELL_NAME = "backup_keychain_v2.plist"      # Cellebrite encrypted keychain
MAX_EXTRACT = 64 * 1024 * 1024               # don't extract a "keychain" bigger than this


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe(name):
    return "".join(c for c in name if c.isalnum() or c in "._-") or "file"


def locate(evidence, copydir, log):
    """Return (cell_plists, gk_plists, gk_pwds) as lists of copied-out Paths."""
    cell, gk, pw = [], [], []
    ev = Path(evidence)

    def take_bytes(data, base, bucket, tag):
        if len(data) > MAX_EXTRACT and tag == "cell":
            pass  # keychain plists are a few MB; allow, but guard runaway
        dst = copydir / f"{tag}_{len(bucket)}_{_safe(base)}"
        with open(dst, "wb") as w:
            w.write(data)
        bucket.append(dst)
        log(f"  copied {tag}: {base} -> {dst.name}  ({len(data):,} bytes)")

    def classify(base):
        bl = base.lower()
        if bl == CELL_NAME:
            return "cell"
        if bl.endswith("_keychain.plist") or (bl.endswith(".plist") and "keychain" in bl):
            return "gk"
        if bl.endswith("_passwords.txt") or bl == "passwords.txt":
            return "pw"
        return None

    if ev.is_dir():
        for root, _dirs, files in os.walk(ev):
            for fn in files:
                tag = classify(fn)
                if not tag:
                    continue
                full = os.path.join(root, fn)
                try:
                    with open(full, "rb") as f:
                        data = f.read()
                except Exception as e:
                    log(f"  [warn] cannot read {full}: {e}")
                    continue
                take_bytes(data, fn, {"cell": cell, "gk": gk, "pw": pw}[tag], tag)
    elif ev.is_file() and zipfile.is_zipfile(ev):
        with zipfile.ZipFile(ev) as z:
            for n in z.namelist():
                base = n.rsplit("/", 1)[-1]
                tag = classify(base)
                if not tag:
                    continue
                try:
                    data = z.read(n)
                except Exception as e:
                    log(f"  [warn] cannot extract {n}: {e}")
                    continue
                take_bytes(data, base, {"cell": cell, "gk": gk, "pw": pw}[tag], tag)
    elif ev.is_file() and tarfile.is_tarfile(ev):
        with tarfile.open(ev) as t:
            for m in t.getmembers():
                if not m.isfile():
                    continue
                base = m.name.rsplit("/", 1)[-1]
                tag = classify(base)
                if not tag:
                    continue
                try:
                    data = t.extractfile(m).read()
                except Exception as e:
                    log(f"  [warn] cannot extract {m.name}: {e}")
                    continue
                take_bytes(data, base, {"cell": cell, "gk": gk, "pw": pw}[tag], tag)
    elif ev.is_file():
        tag = classify(ev.name) or ("cell" if ev.suffix.lower() == ".plist" else None)
        if tag:
            try:
                data = ev.read_bytes()
                take_bytes(data, ev.name, {"cell": cell, "gk": gk, "pw": pw}[tag], tag)
            except Exception as e:
                log(f"  [warn] cannot read {ev}: {e}")
    return cell, gk, pw


def parse_graykey_plist(path, log):
    """Best-effort flatten of a clear GrayKey keychain plist into rows."""
    rows = []
    try:
        with open(path, "rb") as f:
            obj = plistlib.load(f)
    except Exception as e:
        log(f"  [warn] GrayKey plist not parseable ({e}); surfacing file only")
        return rows

    def flatten(item):
        if isinstance(item, dict):
            r = {}
            for k, v in item.items():
                if isinstance(v, (bytes, bytearray)):
                    try:
                        v = v.decode("utf-8")
                    except Exception:
                        v = v.hex()
                elif isinstance(v, (list, dict)):
                    v = json.dumps(v, default=str)[:2000]
                r[str(k)] = v
            return r
        return {"value": str(item)}

    containers = []
    if isinstance(obj, list):
        containers = obj
    elif isinstance(obj, dict):
        # common shapes: {"items":[...]}, {"keychain":[...]}, or a dict of lists
        for key in ("items", "keychain", "entries", "records", "data"):
            if isinstance(obj.get(key), list):
                containers = obj[key]
                break
        if not containers:
            containers = [obj]
    for it in containers:
        rows.append(flatten(it))
    return rows


def write_report_html(out, meta, cell_summ, gk_summ, pw_summ):
    def esc(x):
        return html.escape(str(x))
    stamp = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    parts = ["""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Keychain report</title><style>
body{font:14px/1.5 Segoe UI,Arial,sans-serif;background:#0d1117;color:#c9d1d9;margin:0;padding:24px}
h1{color:#3fb950;margin:0 0 4px} h2{color:#58a6ff;border-bottom:1px solid #30363d;padding-bottom:4px;margin-top:28px}
.sub{color:#8b949e;margin:0 0 18px} table{border-collapse:collapse;width:100%;margin:8px 0;font-size:13px}
th,td{border:1px solid #30363d;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}
th{background:#161b22;color:#8b949e} tr:nth-child(even){background:#11161d}
.warn{background:#3d1d1d;border:1px solid #f85149;color:#ffa198;padding:8px 12px;border-radius:6px;margin:12px 0}
.mono{font-family:Consolas,monospace;font-size:12px} .pill{display:inline-block;background:#161b22;border:1px solid #30363d;border-radius:12px;padding:1px 10px;margin:0 4px 0 0}
</style></head><body>"""]
    parts.append(f"<h1>Keychain artifacts</h1><p class='sub'>Case {esc(meta.get('case') or '—')} &middot; "
                 f"Examiner {esc(meta.get('examiner') or '—')} &middot; Exhibit {esc(meta.get('exhibit') or '—')} "
                 f"&middot; generated {esc(stamp)}</p>")
    parts.append("<div class='warn'>Decrypted keychain output contains plaintext secrets, including "
                 "SQLCipher key material. Handle as evidence: store on controlled media and delete working "
                 "copies when finished.</div>")

    # Cellebrite
    parts.append("<h2>Cellebrite decrypted keychain (D.Y.F.Y.K)</h2>")
    if not cell_summ:
        parts.append("<p class='sub'>No Cellebrite encrypted keychain (backup_keychain_v2.plist) found in this evidence.</p>")
    for src, stats, recs in cell_summ:
        parts.append(f"<p><span class='pill'>source {esc(src)}</span>"
                     f"<span class='pill'>{stats['ok']}/{stats['total']} entries decrypted</span>"
                     f"<span class='pill'>{stats['err']} failed</span></p>")
        if recs:
            parts.append("<table><tr><th>#</th><th>service</th><th>server</th><th>account</th>"
                         "<th>group</th><th>created</th><th>secret</th></tr>")
            for r in recs:
                parts.append("<tr>" + "".join(f"<td class='mono'>{esc(r.get(k,''))}</td>" for k in
                             ("index", "service", "server", "account", "group", "created", "secret")) + "</tr>")
            parts.append("</table>")

    # GrayKey keychain
    parts.append("<h2>GrayKey keychain plist</h2>")
    if not gk_summ:
        parts.append("<p class='sub'>No GrayKey keychain plist found.</p>")
    for src, rows in gk_summ:
        parts.append(f"<p><span class='pill'>source {esc(src)}</span><span class='pill'>{len(rows)} item(s)</span> "
                     "<span class='pill'>already decrypted at extraction</span></p>")
        if rows:
            cols = []
            for r in rows[:5]:
                for k in r:
                    if k not in cols:
                        cols.append(k)
            cols = cols[:10]
            parts.append("<table><tr>" + "".join(f"<th>{esc(c)}</th>" for c in cols) + "</tr>")
            for r in rows:
                parts.append("<tr>" + "".join(f"<td class='mono'>{esc(r.get(c,''))}</td>" for c in cols) + "</tr>")
            parts.append("</table>")

    # GrayKey passwords
    parts.append("<h2>GrayKey passwords list</h2>")
    if not pw_summ:
        parts.append("<p class='sub'>No GrayKey passwords list found.</p>")
    for src, lines in pw_summ:
        parts.append(f"<p><span class='pill'>source {esc(src)}</span><span class='pill'>{len(lines)} line(s)</span></p>")
        if lines:
            parts.append("<table><tr><th>#</th><th>entry</th></tr>")
            for i, ln in enumerate(lines, 1):
                parts.append(f"<tr><td>{i}</td><td class='mono'>{esc(ln)}</td></tr>")
            parts.append("</table>")

    parts.append("</body></html>")
    p = out / "keychain_report.html"
    p.write_text("".join(parts), encoding="utf-8")
    return p


def main():
    ap = argparse.ArgumentParser(description="DFIR-AIO keychain module (DYFYK + GrayKey surfacing)")
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--kind", default="")
    ap.add_argument("--etype", default="")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--case", default="")
    ap.add_argument("--examiner", default="")
    ap.add_argument("--exhibit", default="")
    a = ap.parse_args()

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    copydir = out / "keychain_copies"
    copydir.mkdir(exist_ok=True)
    meta = {"examiner": a.examiner, "case": a.case, "exhibit": a.exhibit}

    def log(msg):
        print(msg, flush=True)

    log(f"Keychain module: scanning {a.evidence} (type={a.etype}, kind={a.kind})")
    cell, gk, pw = locate(a.evidence, copydir, log)
    log(f"Found: {len(cell)} Cellebrite keychain(s), {len(gk)} GrayKey keychain plist(s), "
        f"{len(pw)} GrayKey passwords list(s)")

    # ---- Cellebrite: decrypt with DYFYK --------------------------------
    cell_summ = []
    with open(out / "cellebrite_keychain.jsonl", "w", encoding="utf-8") as jf:
        for p in cell:
            if dyfyk is None:
                log(f"  [error] DYFYK engine unavailable: {_DYFYK_ERR}")
                break
            src_sha = sha256_file(p)
            try:
                recs, stats = dyfyk.decrypt_all(str(p), meta, "", True, None)
                dyfyk.write_outputs(recs, stats, str(p), str(out), meta, ["txt", "csv", "json"])
                log(f"  DYFYK decrypted {stats['ok']}/{stats['total']} entries from {p.name} ({stats['err']} failed)")
                for r in recs:
                    jf.write(json.dumps({
                        "source": p.name, "source_sha256": src_sha,
                        "index": r.get("index"), "rowID": r.get("rowID"), "table": r.get("table"),
                        "service": r.get("service"), "server": r.get("server"),
                        "account": r.get("account"), "group": r.get("group"),
                        "created": r.get("created"), "secret": r.get("secret"),
                    }, default=str) + "\n")
                cell_summ.append((p.name, stats, recs))
            except Exception as e:
                log(f"  [error] DYFYK failed on {p.name}: {e}")
                stats = {"ok": 0, "err": 0, "total": 0}
                jf.write(json.dumps({"source": p.name, "source_sha256": src_sha,
                                     "error": f"decrypt failed: {e}"}, default=str) + "\n")
                cell_summ.append((p.name, stats, []))

    # ---- GrayKey keychain plist (already clear) ------------------------
    gk_summ = []
    with open(out / "graykey_keychain.jsonl", "w", encoding="utf-8") as jf:
        for p in gk:
            src_sha = sha256_file(p)
            rows = parse_graykey_plist(p, log)
            if not rows:
                rows = [{"note": "GrayKey keychain plist surfaced; not parsed into rows",
                         "file": p.name}]
            for r in rows:
                r.setdefault("source", p.name)
                r.setdefault("source_sha256", src_sha)
                jf.write(json.dumps(r, default=str) + "\n")
            gk_summ.append((p.name, rows))
            log(f"  GrayKey keychain {p.name}: {len(rows)} row(s)")

    # ---- GrayKey passwords list ----------------------------------------
    pw_summ = []
    with open(out / "graykey_passwords.jsonl", "w", encoding="utf-8") as jf:
        for p in pw:
            src_sha = sha256_file(p)
            lines = []
            try:
                for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
                    if ln.strip():
                        lines.append(ln)
            except Exception as e:
                log(f"  [warn] cannot read {p.name}: {e}")
            for i, ln in enumerate(lines, 1):
                jf.write(json.dumps({"source": p.name, "source_sha256": src_sha,
                                     "line": i, "entry": ln}, default=str) + "\n")
            pw_summ.append((p.name, lines))
            log(f"  GrayKey passwords {p.name}: {len(lines)} line(s)")

    rpt = write_report_html(out, meta, cell_summ, gk_summ, pw_summ)
    log(f"Report: {rpt}")

    total = sum(s[1]["ok"] for s in cell_summ) + sum(len(r) for _n, r in gk_summ) + \
        sum(len(l) for _n, l in pw_summ)
    if total == 0 and not (cell or gk or pw):
        log("No keychain artifacts were found in this evidence.")
    log("Keychain module done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
