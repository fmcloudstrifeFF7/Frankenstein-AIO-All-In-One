"""API for Data Options / processing, File Types, Deleted & Carved, Media Analysis (media set, GLEAPP GUI,
Scan Photos, local AI check, OCR & speech), registry viewer, hex paging, HxD and VESTIGEX import."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import threading
from pathlib import Path

from flask import abort, jsonify, request, send_file

from .core import catalog, evreport, fsview, importers, localai, mediaset, processing, regview, tools
from .core.config import settings
from .core.jobs import Job, Step, runner
from .server import app, case, err


def _ev(eid):
    e = case().evidence(eid)
    if not e:
        abort(404)
    return e


# ------------------------------------------------------------------ processing (Data Options)
@app.get("/api/process/options")
def process_options():
    return jsonify(processing.describe(case()))


@app.post("/api/process")
def process_run():
    b = request.json or {}
    if not b.get("evidence"):
        return err("Tick at least one data source.")
    return jsonify(processing.process(case(), b["evidence"], b.get("options") or {}, b.get("media") or {}))


@app.post("/api/media/run")
def media_run():
    b = request.json or {}
    try:
        return jsonify(job=processing.media_job(case(), b.get("options") or {}, b.get("media") or {}))
    except RuntimeError as e:
        return err(e)


@app.get("/api/media/extracted-folders")
def media_extracted_folders():
    """Already-extracted media folders from iLEAPP/ALEAPP/DLEAPP/RLEAPP runs in this case (fast scan source)."""
    return jsonify(folders=mediaset.discover_extracted_media(case()))


# ------------------------------------------------------------------ File Types / Deleted & Carved
@app.get("/api/catalog/summary")
def catalog_summary():
    return jsonify(catalog.summary(case(), request.args.get("ev", "")))


@app.post("/api/catalog/rows")
def catalog_rows():
    b = request.json or {}
    r = catalog.rows(case(), b.get("filters") or {}, b.get("sort") or "", bool(b.get("desc")),
                     int(b.get("offset") or 0), int(b.get("limit") or 200))
    for x in r["rows"]:
        for k in ("mtime", "atime", "ctime", "crtime"):
            x[k + "_s"] = catalog.iso(x[k])
    return jsonify(r)


@app.get("/api/catalog/item")
def catalog_item():
    it = catalog.item(case(), int(request.args["id"]))
    if not it:
        return err("not found", 404)
    for k in ("mtime", "atime", "ctime", "crtime"):
        it[k + "_s"] = catalog.iso(it[k])
    ev = case().evidence(it["ev"]) or {}
    it["evidence_name"] = ev.get("name", "")
    return jsonify(it)


def _thumb_for(c, it) -> Path | None:
    tdir = c.root / "cache" / "thumbs"
    tdir.mkdir(parents=True, exist_ok=True)
    out = tdir / f"{it['ev']}_{it['id']}.jpg"
    if out.exists():
        return out
    try:
        from PIL import Image, ImageOps
        try:
            import pillow_heif
            pillow_heif.register_heif_opener()
        except Exception:  # noqa: BLE001
            pass
        src = fsview.materialize(c, c.evidence(it["ev"]), it["node"])
        with Image.open(src) as im:
            im = ImageOps.exif_transpose(im).convert("RGB")
            im.thumbnail((360, 360))
            im.save(out, "JPEG", quality=80)
        return out
    except Exception:  # noqa: BLE001
        return None


@app.get("/api/catalog/lookup")
def catalog_lookup():
    con = catalog.connect(case())
    if not con:
        return jsonify(item=None)
    try:
        r = con.execute("SELECT id FROM files WHERE ev=? AND node=?", (request.args["ev"], request.args["node"])).fetchone()
    finally:
        con.close()
    if not r:
        return jsonify(item=None)
    it = catalog.item(case(), r[0])
    for k in ("mtime", "atime", "ctime", "crtime"):
        it[k + "_s"] = catalog.iso(it[k])
    return jsonify(item=it)


@app.get("/api/catalog/thumb")
def catalog_thumb():
    c = case()
    it = catalog.item(c, int(request.args["id"]))
    if not it or it["category"] != "Pictures":
        abort(404)
    p = _thumb_for(c, it)
    if not p:
        abort(404)
    return send_file(p, max_age=86400)


@app.post("/api/carve")
def carve_run():
    c = case()
    b = request.json or {}
    ev = _ev(b["ev"])
    if ev.get("kind") != "image":
        return err("Carving reads the unallocated space of a disk image (E01 / raw / VHD). Choose a disk image.")
    if not processing._tsk_bin():
        return err("Install The Sleuth Kit from the Tools page first.")
    opts = {"hash": True, "carve_scope": b.get("scope") or "all"}
    out = c.root / "carved" / ev["id"]
    import sys
    from .core.config import MODULES_DIR
    job = Job(f"Carve {ev['id']} {ev['name']} ({'all unallocated' if opts['carve_scope'] == 'all' else 'file-system free space'})",
              "carve", ev["id"], c.output_dir(ev["id"], "carve"), options={**opts, "types": b.get("types")})
    job.steps.append(Step([sys.executable, str(MODULES_DIR / "carve_run.py"), "--evidence", ev["path"], "--out", str(out),
                           "--tsk-bin", processing._tsk_bin(), "--scope", opts["carve_scope"],
                           "--types", ",".join(b.get("types") or ["jpg", "png", "gif", "pdf", "zip"]),
                           "--meta", str(job.outdir)], "carve"))
    job.steps.append(processing._register_carved(c, ev, out, opts))
    c.log("CARVE", f"{ev['id']} scope={opts['carve_scope']} types={b.get('types')}")
    return jsonify(job=runner.submit(job))


# ------------------------------------------------------------------ Media Analysis
def _dirs():
    return processing.media_dirs(case())


@app.get("/api/media/status")
def media_status():
    c = case()
    d = _dirs()
    st = {"set": mediaset.stats(c), "gleapp": (d["gleapp"] / "case.gleapp").exists(),
          "gleapp_running": mediaset.GLEAPP_WEB.running(), "scan": (d["scan"] / "scan.db").exists(),
          "ocr": 0, "docs": 0, "speech": 0, "ai": tools.resolve("ai")["installed"], "gleapp_installed": tools.resolve("gleapp")["installed"],
          "ollama": localai.cfg(), "checks": [{"key": k, "label": l} for k, l in processing.PHOTO_CHECKS],
          "last": settings.get("media_options") or {}}
    if (d["ocr"] / "ocr.jsonl").exists():
        st["ocr"] = sum(1 for _ in open(d["ocr"] / "ocr.jsonl", encoding="utf-8"))
    for fn in ("docs.jsonl", "docs_pdf.jsonl"):
        if (d["ocr"] / fn).exists():
            st["docs"] += sum(1 for _ in open(d["ocr"] / fn, encoding="utf-8"))
    if (d["speech"] / "transcripts.jsonl").exists():
        st["speech"] = sum(1 for _ in open(d["speech"] / "transcripts.jsonl", encoding="utf-8"))
    return jsonify(st)


@app.post("/api/media/gleapp/start")
def media_gleapp_start():
    c = case()
    g = _dirs()["gleapp"]
    if not (g / "case.gleapp").exists():
        return err("The refined media hasn't been through GLEAPP yet. Run Media Analysis → Process media first.")
    try:
        return jsonify(url=mediaset.GLEAPP_WEB.start(g, mediaset.root(c) / "gleapp_web.log"))
    except RuntimeError as e:
        return err(e)


@app.post("/api/media/gleapp/stop")
def media_gleapp_stop():
    mediaset.GLEAPP_WEB.stop()
    return jsonify(ok=True)


@app.post("/api/media/gleapp/import")
def media_gleapp_import():
    try:
        return jsonify(mediaset.gleapp_to_bookmarks(case()))
    except RuntimeError as e:
        return err(e)


def _scan_con():
    p = _dirs()["scan"] / "scan.db"
    if not p.exists():
        abort(make_err("Run Scan Photos first."))
    con = sqlite3.connect(p, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("CREATE TABLE IF NOT EXISTS ai_check (item INTEGER, chk TEXT, verdict TEXT, answer TEXT, model TEXT, "
                "ts TEXT, PRIMARY KEY(item, chk))")
    return con


def make_err(msg):
    from flask import make_response
    return make_response(jsonify(error=msg), 400)


@app.get("/api/scan/summary")
def scan_summary():
    ms = float(request.args.get("min") or 50)
    con = _scan_con()
    try:
        counts = {r[0]: r[1] for r in con.execute("SELECT chk, COUNT(*) FROM scores WHERE score>=? GROUP BY chk", (ms,))}
        ai = {}
        for r in con.execute("SELECT chk, verdict, COUNT(*) FROM ai_check GROUP BY chk, verdict"):
            ai.setdefault(r[0], {})[r[1]] = r[2]
        tot = con.execute("SELECT COUNT(*), SUM(kind='image'), SUM(kind='video') FROM items").fetchone()
        dg = con.execute("SELECT COUNT(DISTINCT grp), COUNT(*) FROM dupes").fetchone()
        return jsonify(counts=counts, ai=ai, items=tot[0], images=tot[1] or 0, videos=tot[2] or 0,
                       dup_groups=dg[0], dup_items=dg[1],
                       checks=[{"key": k, "label": l} for k, l in processing.PHOTO_CHECKS])
    finally:
        con.close()


def _prov(c, rels):
    con = catalog.connect_ro(c)
    if not con:
        return {}
    try:
        out = {}
        for i in range(0, len(rels), 500):
            part = rels[i:i + 500]
            for r in catalog.read_rows(con, f"SELECT * FROM media_set WHERE rel IN ({','.join('?' * len(part))})", part):
                out[r["rel"]] = dict(r)
        return out
    finally:
        con.close()


@app.post("/api/scan/list")
def scan_list():
    c = case()
    b = request.json or {}
    chk, ms = b.get("check") or "weapons", float(b.get("min") or 50)
    aif = b.get("ai") or "hide_rejected"
    con = _scan_con()
    try:
        if chk == "duplicates":
            rows = [dict(r) for r in con.execute(
                "SELECT d.grp, d.sim AS score, i.* FROM dupes d JOIN items i ON i.id=d.item ORDER BY d.grp, i.rel")]
            total = len(rows)
            rows = rows[int(b.get("offset") or 0): int(b.get("offset") or 0) + int(b.get("limit") or 300)]
        else:
            w = "s.chk=? AND s.score>=?"
            a = [chk, ms]
            if aif == "hide_rejected":
                w += " AND COALESCE(ac.verdict,'')!='rejected'"
            elif aif in ("confirmed", "rejected", "unsure"):
                w += " AND ac.verdict=?"
                a.append(aif)
            elif aif == "unchecked":
                w += " AND ac.verdict IS NULL"
            base = (f"FROM scores s JOIN items i ON i.id=s.item LEFT JOIN ai_check ac ON ac.item=s.item AND ac.chk=s.chk "
                    f"WHERE {w}")
            total = con.execute(f"SELECT COUNT(*) {base}", a).fetchone()[0]
            rows = [dict(r) for r in con.execute(
                f"SELECT i.*, s.score, s.frame, ac.verdict, ac.answer, ac.model {base} ORDER BY s.score DESC LIMIT ? OFFSET ?",
                a + [int(b.get("limit") or 300), int(b.get("offset") or 0)])]
        prov = _prov(c, [r["rel"] for r in rows])
        for r in rows:
            p = prov.get(r["rel"]) or {}
            r.update(ev=p.get("ev"), node=p.get("node"), path=p.get("path") or r["rel"], deleted=p.get("deleted"),
                     carved=p.get("carved"), md5=p.get("md5"), markers=json.loads(r.get("markers") or "[]"))
        return jsonify(rows=rows, total=total)
    finally:
        con.close()


@app.get("/api/scan/thumb")
def scan_thumb():
    p = (_dirs()["scan"] / "thumbs" / f"{int(request.args['id'])}.jpg")
    if not p.is_file():
        abort(404)
    return send_file(p, max_age=86400)


@app.get("/api/media/file")
def media_file():
    md = _dirs()["media"].resolve()
    p = (md / request.args["rel"]).resolve()
    try:
        p.relative_to(md)
    except ValueError:
        abort(404)
    if not p.is_file():
        abort(404)
    return send_file(p, conditional=True)


@app.get("/api/aicheck/test")
def aicheck_test():
    return jsonify(localai.test())


@app.post("/api/aicheck/run")
def aicheck_run():
    c = case()
    b = request.json or {}
    d = _dirs()
    if not (d["scan"] / "scan.db").exists():
        return err("Run Scan Photos first.")
    t = localai.test()
    if not t["ok"]:
        return err(t.get("error") or f"Model {t['model']} isn't available in Ollama.")
    checks = [x for x in (b.get("checks") or list(localai.QUESTIONS)) if x in localai.QUESTIONS]
    ms = float(b.get("min") or 50)
    job = Job(f"Check photo-scan hits with local AI ({t['model']})", "aicheck", None, mediaset.root(c) / "jobs",
              options={"checks": checks, "min": ms})
    job.steps.append(lambda j, log: localai.run(d["scan"], d["media"], checks, ms, log, j, redo=bool(b.get("redo"))))
    c.log("LOCAL AI CHECK", f"model={t['model']} checks={checks} min={ms}")
    return jsonify(job=runner.submit(job))


@app.get("/api/textspeech")
def textspeech():
    c = case()
    kind = request.args.get("kind", "ocr")
    q = (request.args.get("q") or "").lower()
    d = _dirs()
    paths = {"ocr": [d["ocr"] / "ocr.jsonl"], "docs": [d["ocr"] / "docs_pdf.jsonl", d["ocr"] / "docs.jsonl"],
             "speech": [d["speech"] / "transcripts.jsonl"]}.get(kind, [d["ocr"] / "ocr.jsonl"])
    rows = []
    for p in paths:
        if not p.exists():
            continue
        for line in open(p, encoding="utf-8"):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if q and q not in (r.get("text") or "").lower() and q not in (r.get("display") or r.get("file") or "").lower():
                continue
            rows.append(r)
    if kind == "speech":
        prov = _prov(c, [r.get("file", "") for r in rows])
        for r in rows:
            m = prov.get(r.get("file", "")) or {}
            r.update(ev=m.get("ev"), node=m.get("node"), display=m.get("path") or r.get("file"), rel=r.get("file"))
    else:
        md = d["media"]
        for r in rows:
            if r.get("key", "").startswith("m:"):
                r["rel"] = r["key"][2:]
    return jsonify(rows=rows[:2000], total=len(rows))


# ------------------------------------------------------------------ registry viewer
def _local(b) -> Path:
    c = case()
    if b.get("ev"):
        return fsview.materialize(c, _ev(b["ev"]), b["node"])
    if b.get("rel"):
        p = (_dirs()["media"] / b["rel"]).resolve()
        if p.is_file():
            return p
    p = Path(b.get("path") or "")
    if p.is_file() and (c.contains(p) or any(_under(p, Path(e["path"])) for e in c.evidence_list())):
        return p
    abort(404)


def _under(p: Path, root: Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


@app.get("/api/reg/key")
def reg_key():
    try:
        return jsonify(regview.key(_local(request.args), request.args.get("key", "")))
    except Exception as e:  # noqa: BLE001
        return err(f"This hive can't be read (truncated, damaged or still dirty from its .LOG files): {e}")


@app.get("/api/reg/search")
def reg_search():
    try:
        return jsonify(results=regview.search(_local(request.args), request.args["q"]))
    except Exception as e:  # noqa: BLE001
        return err(e)


# ------------------------------------------------------------------ hex paging + HxD
@app.get("/api/hex")
def hex_page():
    p = _local(request.args)
    off = max(0, int(request.args.get("offset") or 0))
    n = min(int(request.args.get("len") or 4096), 65536)
    size = p.stat().st_size
    with open(p, "rb") as f:
        f.seek(off)
        data = f.read(n)
    return jsonify(offset=off, size=size, hex=data.hex())


@app.get("/api/hex/find")
def hex_find():
    p = _local(request.args)
    q = request.args.get("q", "")
    start = int(request.args.get("from") or 0)
    mode = request.args.get("mode", "text")
    try:
        needles = [bytes.fromhex(q.replace(" ", ""))] if mode == "hex" else [q.encode("utf-8"), q.encode("utf-16-le")]
    except ValueError:
        return err("Not valid hex.")
    best = -1
    with open(p, "rb") as f:
        f.seek(start)
        base, tail = start, b""
        while True:
            chunk = f.read(8 << 20)
            if not chunk:
                break
            buf = tail + chunk
            hits = [buf.find(nd) for nd in needles if nd]
            hits = [h for h in hits if h >= 0]
            if hits:
                best = base - len(tail) + min(hits)
                break
            keep = max(len(nd) for nd in needles) - 1
            tail = buf[-keep:] if keep else b""
            base += len(chunk)
    return jsonify(offset=best)


@app.post("/api/hxd/open")
def hxd_open():
    c = case()
    b = request.json or {}
    if not tools.resolve("hxd")["installed"]:
        return err("HxD isn't installed or located yet (Tools → HxD → Install or Locate…).")
    src = _local(b)
    dest_dir = c.root / "cache" / "hxd"
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = Path(b.get("name") or src.name).name
    dest = dest_dir / name
    if dest.exists():
        try:
            os.chmod(dest, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
    shutil.copy2(src, dest)
    os.chmod(dest, stat.S_IREAD)            # read-only copy: edits can't be saved over it
    tools.launch("hxd", [str(dest)])
    c.log("OPENED IN HxD", f"{b.get('ev') or ''}:{b.get('node') or b.get('rel') or b.get('path')} (read-only copy {dest})")
    return jsonify(ok=True, path=str(dest))


# ------------------------------------------------------------------ VESTIGEX case import
@app.post("/api/import/vestigex")
def import_vestigex():
    c = case()
    b = request.json or {}
    p = Path((b.get("path") or "").strip().strip('"'))
    if p.is_dir():
        p = p / "vestigex.db"
    if not p.is_file():
        return err("Choose a VESTIGEX case folder (it holds case.vestigex and vestigex.db) or its vestigex.db file.")
    job = Job(f"Import VESTIGEX case {p.parent.name}", "vestigex_import", None, c.root / "output" / "_vestigex",
              options={"path": str(p)})
    job.steps.append(lambda j, log: importers.import_vestigex(c, c.store, p, j, log))
    c.log("VESTIGEX IMPORT", str(p))
    return jsonify(job=runner.submit(job))


# ------------------------------------------------------------------ Media Analysis records (VESTIGEX-style list)
CHECK_LABEL = dict(processing.PHOTO_CHECKS)
MA_CATS = ([("all", "All"), ("exif", "Photo EXIF"), ("speech", "Speech transcripts"), ("ocr", "Text in images (OCR)")]
           + [(k, l) for k, l in processing.PHOTO_CHECKS])


def _ma_records(c, cat: str, ms: float, aif: str) -> tuple[list, dict]:
    """Every Media Analysis record as {time, source, artifact, summary, ...}; also returns per-category counts
    (None = that analysis hasn't run)."""
    d = _dirs()
    evn = {e["id"]: e["name"] for e in c.evidence_list()}
    counts = {k: None for k, _ in MA_CATS}
    exif = {}
    con = catalog.connect_ro(c)
    man = {}
    if con:
        try:
            exif = {r["rel"]: dict(r) for r in catalog.read_rows(con, "SELECT * FROM media_exif")}
            man = {r["rel"]: dict(r) for r in catalog.read_rows(con, "SELECT * FROM media_set")}
        finally:
            con.close()
    if exif:
        counts["exif"] = len(exif)
    recs = []

    def base(rel, artifact, summary, **kw):
        m, e = man.get(rel) or {}, exif.get(rel) or {}
        return {"time": e.get("taken") or "", "ts": e.get("taken_ts") or 0, "source": f"{m.get('ev', '')} {evn.get(m.get('ev'), '')}".strip(),
                "artifact": artifact, "summary": summary, "rel": rel, "ev": m.get("ev"), "node": m.get("node"),
                "path": m.get("path") or rel, "deleted": m.get("deleted"), "carved": m.get("carved"), "md5": m.get("md5"),
                "category": m.get("category"), **kw}

    want = lambda k: cat in ("all", k)
    if want("exif"):
        for rel, e in exif.items():
            bits = [x for x in (e.get("make"), e.get("model"), e.get("software")) if x]
            gps = f"GPS {e['lat']:.5f}, {e['lon']:.5f}" if e.get("lat") is not None else ""
            recs.append(base(rel, "Photo EXIF", " · ".join([e.get("path") or rel] + bits + ([gps] if gps else [])),
                             kind="exif", fields=json.loads(e.get("fields") or "{}"), lat=e.get("lat"), lon=e.get("lon"),
                             time_src=e.get("time_src")))
    sdb = d["scan"] / "scan.db"
    if sdb.exists():
        s = sqlite3.connect(sdb)
        s.row_factory = sqlite3.Row
        try:
            s.execute("CREATE TABLE IF NOT EXISTS ai_check (item INTEGER, chk TEXT, verdict TEXT, answer TEXT, model TEXT, ts TEXT, PRIMARY KEY(item, chk))")
            done = json.loads((s.execute("SELECT v FROM meta WHERE k='checks'").fetchone() or ["[]"])[0])
            hide = {"hide_rejected": "AND COALESCE(a.verdict,'')!='rejected'", "confirmed": "AND a.verdict='confirmed'",
                    "rejected": "AND a.verdict='rejected'", "unsure": "AND a.verdict='unsure'",
                    "unchecked": "AND a.verdict IS NULL"}.get(aif, "")
            for k in done:
                if k == "duplicates":
                    continue
                counts[k] = s.execute(f"SELECT COUNT(*) FROM scores sc LEFT JOIN ai_check a ON a.item=sc.item AND a.chk=sc.chk "
                                      f"WHERE sc.chk=? AND sc.score>=? {hide}", (k, ms)).fetchone()[0]
            if "duplicates" in done:
                counts["duplicates"] = s.execute("SELECT COUNT(*) FROM dupes").fetchone()[0]
            lab = dict(MA_CATS)
            for r in s.execute(f"SELECT i.*, sc.chk, sc.score, sc.frame, a.verdict, a.answer, a.model FROM scores sc JOIN items i "
                               f"ON i.id=sc.item LEFT JOIN ai_check a ON a.item=sc.item AND a.chk=sc.chk WHERE sc.score>=? {hide}",
                               (ms,)):
                if not want(r["chk"]):
                    continue
                v = {"confirmed": " · AI ✓", "rejected": " · AI ✗", "unsure": " · AI ?"}.get(r["verdict"] or "", "")
                mk = json.loads(r["markers"] or "[]")
                recs.append(base(r["rel"], lab.get(r["chk"], r["chk"]), f"score {r['score']:.0f}{v} · {(man.get(r['rel']) or {}).get('path') or r['rel']}"
                                 + (f" · {', '.join(mk)}" if mk and r["chk"] == "ai_generated" else ""),
                                 kind="scan", chk=r["chk"], score=r["score"], frame=r["frame"], item=r["id"], verdict=r["verdict"],
                                 answer=r["answer"], model=r["model"], markers=mk, univfd=r["univfd"], skin=r["skin"],
                                 media_kind=r["kind"], w=r["w"], h=r["h"]))
            if want("duplicates"):
                for r in s.execute("SELECT d.grp, d.sim, i.* FROM dupes d JOIN items i ON i.id=d.item ORDER BY d.grp"):
                    recs.append(base(r["rel"], "Near-duplicate pictures", f"group {r['grp']} · similarity {r['sim']:.0f}% · "
                                     f"{(man.get(r['rel']) or {}).get('path') or r['rel']}", kind="dupe", grp=r["grp"],
                                     score=r["sim"], item=r["id"], media_kind=r["kind"]))
        finally:
            s.close()
    if (d["ocr"] / "ocr.jsonl").exists():
        rows = [json.loads(l) for l in open(d["ocr"] / "ocr.jsonl", encoding="utf-8") if l.strip()]
        counts["ocr"] = len(rows)
        if want("ocr"):
            for r in rows:
                rel = r["key"][2:] if r.get("key", "").startswith("m:") else ""
                rec = base(rel, "Text in images (OCR)" if r.get("kind") != "pdf" else "Text in PDF (OCR)",
                           (r.get("text") or "").replace("\n", " ")[:300], kind="ocr", text=r.get("text"), pages=r.get("pages"))
                if not rel:
                    rec.update(source=f"{r.get('ev', '')} {evn.get(r.get('ev'), '')}".strip(), path=r.get("display"), ev=r.get("ev"))
                recs.append(rec)
    if (d["speech"] / "transcripts.jsonl").exists():
        rows = [json.loads(l) for l in open(d["speech"] / "transcripts.jsonl", encoding="utf-8") if l.strip()]
        counts["speech"] = len(rows)
        if want("speech"):
            for r in rows:
                recs.append(base(r.get("file", ""), "Speech transcript",
                                 f"[{r.get('language') or '?'}] " + (r.get("text") or "")[:300], kind="speech",
                                 text=r.get("text"), segments=r.get("segments"), language=r.get("language"),
                                 duration=r.get("duration")))
    counts["all"] = sum(v for k, v in counts.items() if k not in ("all",) and v)
    return recs, counts


@app.post("/api/media/records")
def media_records():
    c = case()
    b = request.json or {}
    recs, counts = _ma_records(c, b.get("cat") or "all", float(b.get("min") or 50), b.get("ai") or "hide_rejected")
    f = b.get("filters") or {}
    q = (b.get("q") or "").lower()

    def ok(r):
        if q and q not in f"{r['summary']} {r['path']} {r['source']} {r.get('text') or ''}".lower():
            return False
        for k in ("source", "artifact", "summary"):
            if f.get(k) and f[k].lower() not in str(r.get(k) or "").lower():
                return False
        if f.get("time"):
            t = f["time"].strip()
            if ".." in t:
                a, z = t.split("..", 1)
                if not (a.strip() <= (r["time"] or "")[:len(a.strip())] and (r["time"] or "")[:len(z.strip())] <= z.strip()):
                    return False
            elif t.startswith(">"):
                if not (r["time"] or "") > t[1:].strip():
                    return False
            elif t.startswith("<"):
                if not ((r["time"] or "") and r["time"] < t[1:].strip()):
                    return False
            elif not (r["time"] or "").startswith(t):
                return False
        return True
    recs = [r for r in recs if ok(r)]
    sort = b.get("sort") or "time"
    key = {"time": lambda r: r["ts"] or 0, "source": lambda r: r["source"], "artifact": lambda r: r["artifact"],
           "summary": lambda r: r["summary"], "score": lambda r: r.get("score") or 0}.get(sort, lambda r: r["ts"] or 0)
    recs.sort(key=key, reverse=b.get("desc", True))
    off, lim = int(b.get("offset") or 0), int(b.get("limit") or 200)
    return jsonify(rows=recs[off:off + lim], total=len(recs), counts=counts, cats=MA_CATS)


@app.post("/api/triage")
def triage():
    """Quick Media Triage: fast, metadata-only filtering over the media set (no AI). Reads the catalog's
    media_set joined with the file catalog (size, type, dates) and photo EXIF (GPS, camera) when present."""
    c = case()
    b = request.json or {}
    con = catalog.connect_ro(c)
    if not con:
        return jsonify(rows=[], total=0, facets={}, note="Process a data source first (no media set yet).")
    try:
        have = catalog.read_rows(con, "SELECT name FROM sqlite_master WHERE type='table' AND name='media_set'", [])
        if not have:
            return jsonify(rows=[], total=0, facets={}, note="No media set yet — run Data Options → Process Evidence.")
        base = ("FROM media_set m LEFT JOIN files f ON f.id=m.file_id "
                "LEFT JOIN media_exif e ON e.rel=m.rel")
        where, args = [], []
        kind = b.get("kind") or "all"
        if kind == "image":
            where.append("m.category='Pictures'")
        elif kind == "video":
            where.append("m.category='Videos'")
        else:
            where.append("m.category IN ('Pictures','Videos')")
        if b.get("ext"):
            where.append("lower(COALESCE(f.ext,''))=?"); args.append("." + b["ext"].lstrip(".").lower())
        if b.get("size_min"):
            where.append("m.size>=?"); args.append(int(float(b["size_min"]) * 1024))      # KB -> bytes
        if b.get("size_max"):
            where.append("m.size<=?"); args.append(int(float(b["size_max"]) * 1024))
        if b.get("gps") == "yes":
            where.append("e.lat IS NOT NULL")
        elif b.get("gps") == "no":
            where.append("e.lat IS NULL")
        if b.get("deleted"):
            where.append("m.deleted=1")
        if b.get("carved"):
            where.append("m.carved=1")
        if b.get("make"):
            where.append("lower(COALESCE(e.make,'')) LIKE ?"); args.append("%" + b["make"].lower() + "%")
        if b.get("q"):
            where.append("lower(m.path) LIKE ?"); args.append("%" + b["q"].lower() + "%")
        dcol = "COALESCE(e.taken_ts, f.mtime)"
        if b.get("date_from"):
            where.append(f"{dcol} >= ?"); args.append(_parse_day(b["date_from"]))
        if b.get("date_to"):
            where.append(f"{dcol} <= ?"); args.append(_parse_day(b["date_to"], end=True))
        w = " WHERE " + " AND ".join(where)
        sort = {"date": f"{dcol} DESC", "size": "m.size DESC", "path": "m.path"}.get(b.get("sort") or "date", f"{dcol} DESC")
        total = catalog.read_rows(con, f"SELECT COUNT(*) n {base}{w}", args)[0]["n"]
        off, lim = int(b.get("offset") or 0), min(int(b.get("limit") or 120), 500)
        rows = [dict(r) for r in catalog.read_rows(
            con, f"SELECT m.rel, m.ev, m.node, m.path, m.category, m.size, m.deleted, m.carved, m.md5, "
                 f"f.ext, f.mtime, e.taken, e.taken_ts, e.lat, e.lon, e.make, e.model, e.w, e.h "
                 f"{base}{w} ORDER BY {sort} LIMIT ? OFFSET ?", args + [lim, off])]
        evn = {ev["id"]: ev["name"] for ev in c.evidence_list()}
        for r in rows:
            r["mtime_s"] = catalog.iso(r["mtime"]) if r.get("mtime") else ""
            r["kind"] = "video" if r["category"] == "Videos" else "image"
            r["evidence_name"] = evn.get(r["ev"], "")
        # facets for the filter bar (computed over the whole filtered-by-kind set, cheap)
        kw = " WHERE m.category IN ('Pictures','Videos')"
        fac = catalog.read_rows(con, f"SELECT COUNT(*) n, SUM(m.category='Pictures') img, SUM(m.category='Videos') vid, "
                                     f"SUM(e.lat IS NOT NULL) gps, MAX(m.size) mx {base}{kw}", [])[0]
        exts = [dict(r) for r in catalog.read_rows(
            con, f"SELECT lower(f.ext) ext, COUNT(*) n {base}{kw} AND f.ext IS NOT NULL AND f.ext!='' "
                 f"GROUP BY lower(f.ext) ORDER BY n DESC LIMIT 25", [])]
        facets = {"total": fac["n"], "images": fac["img"] or 0, "videos": fac["vid"] or 0,
                  "with_gps": fac["gps"] or 0, "max_size": fac["mx"] or 0, "extensions": exts}
        return jsonify(rows=rows, total=total, facets=facets)
    finally:
        con.close()


def _parse_day(s: str, end: bool = False) -> float:
    import datetime as _dt
    s = (s or "").strip()
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y"):
        try:
            d = _dt.datetime.strptime(s, fmt).replace(tzinfo=_dt.timezone.utc)
            if end:
                d = d.replace(hour=23, minute=59, second=59)
            return d.timestamp()
        except ValueError:
            continue
    try:
        return float(s)
    except ValueError:
        return 0.0 if not end else 9e18


@app.get("/api/media/thumb")
def media_thumb():
    """Thumbnail of a media-set file (scan thumbnails when available, else made on demand)."""
    c = case()
    rel = request.args["rel"]
    md = _dirs()["media"].resolve()
    p = (md / rel).resolve()
    try:
        p.relative_to(md)
    except ValueError:
        abort(404)
    tdir = c.root / "cache" / "mthumbs"
    tdir.mkdir(parents=True, exist_ok=True)
    import hashlib as _h
    out = tdir / (_h.sha1(rel.encode()).hexdigest() + ".jpg")
    if not out.exists():
        try:
            from PIL import Image, ImageOps
            with Image.open(p) as im:
                im = ImageOps.exif_transpose(im).convert("RGB")
                im.thumbnail((360, 360))
                im.save(out, "JPEG", quality=80)
        except Exception:  # noqa: BLE001
            sdb = _dirs()["scan"] / "scan.db"
            if sdb.exists():
                s = sqlite3.connect(sdb)
                r = s.execute("SELECT id FROM items WHERE rel=?", (rel,)).fetchone()
                s.close()
                if r and (_dirs()["scan"] / "thumbs" / f"{r[0]}.jpg").exists():
                    return send_file(_dirs()["scan"] / "thumbs" / f"{r[0]}.jpg", max_age=86400)
            abort(404)
    return send_file(out, max_age=86400)


# ------------------------------------------------------------------ Search: Hash Sets, YARA Rules
from .core import hashsets, insight  # noqa: E402
from .core import modules as _modules  # noqa: E402


@app.get("/api/hashsets")
def hs_list():
    c = case()
    return jsonify(sets=hashsets.list_sets(), **hashsets.matches(c))


@app.post("/api/hashsets/import")
def hs_import():
    b = request.json or {}
    p = (b.get("path") or "").strip().strip('"')
    if not Path(p).is_file():
        return err("Choose a hash list file (.txt / .csv / .json Project VIC / NSRL RDSv3 .db).")
    try:
        r = hashsets.import_file(p, b.get("name") or "", b.get("kind") or "alert")
    except Exception as e:  # noqa: BLE001
        return err(e)
    case().log("HASH SET IMPORTED", f"{p} {r['count']} hashes kind={b.get('kind')}")
    return jsonify(r)


@app.post("/api/hashsets/delete")
def hs_delete():
    hashsets.delete(int((request.json or {})["id"]))
    return jsonify(ok=True)


def _yara_dir() -> Path:
    from .core.config import data_dir
    p = Path(settings.get("yara_rules") or (data_dir() / "yara"))
    if p.is_file():
        p = p.parent
    p.mkdir(parents=True, exist_ok=True)
    return p


@app.get("/api/yara")
def yara_list():
    d = _yara_dir()
    files = []
    for f in sorted(list(d.rglob("*.yar")) + list(d.rglob("*.yara"))):
        st, msg = "ok", ""
        try:
            import yara
            yara.compile(filepath=str(f))
        except ImportError:
            st, msg = "?", "yara-python not installed"
        except Exception as e:  # noqa: BLE001
            st, msg = "error", str(e)[:300]
        rules = len(re.findall(r"^\s*(?:private\s+|global\s+)*rule\s+\w+", f.read_text("utf-8", "replace"), re.M))
        files.append({"path": str(f), "name": f.name, "rules": rules, "status": st, "error": msg, "size": f.stat().st_size})
    c = case()
    jobs = [j for j in c.jobs(500) if j["module"] == "yara"]
    return jsonify(folder=str(d), files=files, jobs=jobs[:20])


@app.post("/api/yara/save")
def yara_save():
    b = request.json or {}
    name = re.sub(r"[^\w.-]", "_", b.get("name") or "my_rules.yar")
    if not name.endswith((".yar", ".yara")):
        name += ".yar"
    text = b.get("text") or ""
    try:
        import yara
        yara.compile(source=text)
    except ImportError:
        pass
    except Exception as e:  # noqa: BLE001
        return err(f"Rule doesn't compile: {e}")
    p = _yara_dir() / name
    p.write_text(text, "utf-8")
    return jsonify(path=str(p))


@app.post("/api/yara/import")
def yara_import():
    src = Path(((request.json or {}).get("path") or "").strip().strip('"'))
    d = _yara_dir()
    n = 0
    files = [src] if src.is_file() else list(src.rglob("*.yar")) + list(src.rglob("*.yara")) if src.is_dir() else []
    for f in files:
        shutil.copy2(f, d / f.name)
        n += 1
    if not n:
        return err("No .yar / .yara files there.")
    return jsonify(imported=n)


@app.post("/api/yara/scan")
def yara_scan():
    c = case()
    ids, errs = [], []
    for ev in c.evidence_list():
        if ev["type"] not in _modules.BY_ID["yara"].applies or ev.get("kind") == "image":
            continue
        try:
            ids.append(runner.submit(_modules.build_job(c, ev, "yara", {"rules": str(_yara_dir())})))
        except Exception as e:  # noqa: BLE001
            errs.append(f"{ev['id']}: {e}")
    return jsonify(jobs=ids, errors=errs)


import re  # noqa: E402


# ------------------------------------------------------------------ Analysis: Connections, AI Investigation
@app.post("/api/connections/build")
def conn_build():
    c = case()
    job = Job("Connections: link e-mail addresses, phone numbers, accounts, IPs and web domains across artifacts",
              "connections", None, c.root / "output" / "_connections")
    job.steps.append(lambda j, log: insight.build(c.store, log))
    return jsonify(job=runner.submit(job))


@app.get("/api/connections")
def conn_list():
    return jsonify(entities=insight.entities(case().store, request.args.get("type", ""), request.args.get("q", "")))


@app.get("/api/connections/entity")
def conn_entity():
    return jsonify(insight.entity(case().store, int(request.args["id"])))


@app.get("/api/connections/shared")
def conn_shared():
    return jsonify(records=insight.shared(case().store, int(request.args["a"]), int(request.args["b"])))


@app.post("/api/axiom/ingest")
def axiom_ingest():
    """Manually ingest a Magnet AXIOM portable case (Case.mfdb) for validation testing: locate the mfdb,
    register a done 'axiom' job, run the importer, and refresh the comparison index."""
    import io as _io
    c = case()
    body = request.json or {}
    raw = (body.get("path") or "").strip().strip('"')
    ev = (body.get("evidence") or "").strip()
    if not raw:
        return err("Pick the AXIOM portable case folder.")
    folder = raw if os.path.isdir(raw) else os.path.dirname(raw)
    if not os.path.isdir(folder):
        return err("That folder does not exist on this machine.")
    found = None
    for p in (Path(folder) / "Case.mfdb", Path(folder) / "Case Files" / "Case.mfdb"):
        if p.exists():
            found = p
            break
    if found is None:
        g = list(Path(folder).glob("*/Case.mfdb")) or list(Path(folder).glob("*/*/Case.mfdb"))
        found = g[0] if g else None
    if found is None:
        return err("No Case.mfdb found there. Point at the AXIOM portable case folder (it contains Case Files\\Case.mfdb).")
    logp = str(Path(folder) / "axiom_ingest.log")
    jid = c.add_job("AXIOM results ingest", "axiom", ev or None, str(found.parent), logp, {})
    c.update_job(jid, status="done")
    n = importers.import_job(c, c.store, c.job(jid), force=True)
    r = insight.build(c.store, _io.StringIO())
    c.log("AXIOM INGEST", f"{n} rows from {found}")
    with c.store.lock:
        tcount = c.store.db.execute("SELECT COUNT(*) FROM tables WHERE job=?", (jid,)).fetchone()[0]
    return jsonify(ok=True, rows=n, tables=tcount, corroborated=r.get("corroborated", 0))


@app.post("/api/iped/ingest")
def iped_ingest():
    """Manually pull an IPED case (processed outside Frankenstein) into this case: locate FileList.csv,
    register a done 'iped' job pointed at it, run the normal importer, and refresh the comparison index."""
    import io as _io
    c = case()
    body = request.json or {}
    raw = (body.get("path") or "").strip().strip('"')
    ev = (body.get("evidence") or "").strip()
    if not raw:
        return err("Pick the IPED output folder.")
    folder = raw if os.path.isdir(raw) else os.path.dirname(raw)
    if not os.path.isdir(folder):
        return err("That folder does not exist on this machine.")
    found = None
    for p in (Path(folder) / "FileList.csv", Path(folder) / "case" / "FileList.csv"):
        if p.exists():
            found = p
            break
    if found is None:
        g = list(Path(folder).glob("*/FileList.csv")) or list(Path(folder).glob("*/case/FileList.csv"))
        found = g[0] if g else None
    if found is None:
        return err("No FileList.csv found there. In IPED, enable 'File List CSV' and re-run, or point at the IPED output / case folder.")
    logp = str(Path(folder) / "iped_ingest.log")
    jid = c.add_job("IPED results ingest", "iped", ev or None, str(found.parent), logp, {})
    c.update_job(jid, status="done")
    n = importers.import_job(c, c.store, c.job(jid), force=True)
    r = insight.build(c.store, _io.StringIO())
    c.log("IPED INGEST", f"{n} rows from {found}")
    with c.store.lock:
        tcount = c.store.db.execute("SELECT COUNT(*) FROM tables WHERE job=?", (jid,)).fetchone()[0]
    return jsonify(ok=True, rows=n, tables=tcount, corroborated=r.get("corroborated", 0))


@app.get("/api/comparison")
def comparison_list():
    c = case()
    all_items = insight.corroborations(c.store, 2, 5000)
    types = sorted({i["type"] for i in all_items})
    return jsonify(items=all_items, types=types, total=len(all_items))


@app.post("/api/comparison/rebuild")
def comparison_rebuild():
    import io as _io
    c = case()
    r = insight.build(c.store, _io.StringIO())
    c.log("COMPARISON REBUILT", f"{r.get('corroborated', 0)} corroborated value(s)")
    return jsonify(r)


@app.post("/api/aiinv/ask")
def aiinv_ask():
    c = case()
    q = ((request.json or {}).get("q") or "").strip()
    if not q:
        return err("Ask a question.")
    try:
        st = c.store.stats()
        r = insight.ask(c.store, q, {"case": c.info().get("name"), "artifact_tables": st.get("tables"),
                                     "rows": st.get("rows"), "groups": [(g["grp"], g["rows"]) for g in st.get("by_group", [])][:15]})
    except Exception as e:  # noqa: BLE001
        return err(e)
    c.log("AI QUESTION", q)
    return jsonify(r)


@app.get("/api/aiinv/history")
def aiinv_history():
    return jsonify(items=insight.history(case().store))


# ------------------------------------------------------------------ Artifacts: Registry hives, SQLite databases
@app.get("/api/hives")
def hives():
    con = catalog.connect(case())
    if not con:
        return jsonify(hives=[])
    try:
        rows = [dict(r) for r in con.execute(
            "SELECT id, ev, node, path, name, size, mtime, deleted, carved FROM files WHERE type='Registry hive' ORDER BY ev, path")]
    finally:
        con.close()
    for r in rows:
        r["mtime_s"] = catalog.iso(r["mtime"])
    return jsonify(hives=rows)


APP_RE = [(re.compile(p, re.I), a) for p, a in [
    (r"data/data/([\w.]+)/", None), (r"Containers/(?:Shared/AppGroup|Data/Application)/[0-9A-F-]{36}/", None),
    (r"Library/SMS/", "Messages (iOS)"), (r"AddressBook", "Contacts (iOS)"), (r"CallHistory", "Phone / calls (iOS)"),
    (r"Library/Safari", "Safari"), (r"Google/Chrome|chrome", "Chrome"), (r"Mozilla/Firefox|firefox", "Firefox"),
    (r"Microsoft/Edge", "Edge"), (r"Photos\.sqlite|PhotoData", "Photos (iOS)"), (r"knowledgeC", "KnowledgeC (iOS)"),
    (r"whatsapp", "WhatsApp"), (r"telegram", "Telegram"), (r"signal", "Signal")]]


def _app_of(path: str) -> str:
    for rx, label in APP_RE:
        m = rx.search(path)
        if m:
            if label:
                return label
            if m.groups():
                return m.group(1)
    parts = path.split("/")
    return parts[-2] if len(parts) > 1 else "(root)"


@app.get("/api/sqlitedbs")
def sqlitedbs():
    con = catalog.connect(case())
    if not con:
        return jsonify(groups=[])
    try:
        rows = [dict(r) for r in con.execute(
            "SELECT id, ev, node, path, name, size, mtime, deleted, carved FROM files WHERE type='SQLite' ORDER BY path")]
    finally:
        con.close()
    groups = {}
    for r in rows:
        r["mtime_s"] = catalog.iso(r["mtime"])
        groups.setdefault(_app_of(r["path"]), []).append(r)
    return jsonify(groups=[{"app": k, "dbs": v} for k, v in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0].lower()))])


# ------------------------------------------------------------------ conversation view for chat tables
from .core import conversations  # noqa: E402


@app.get("/api/conversations/threads")
def conv_threads():
    return jsonify(conversations.threads(case().store, int(request.args["tid"]), request.args.get("q", "")))


@app.get("/api/conversations/messages")
def conv_messages():
    c = case()
    r = conversations.messages(c.store, int(request.args["tid"]), request.args.get("thread", ""))
    for m in r["messages"]:
        m["media"] = [{"path": p, "url": ("/case/" + Path(p).resolve().relative_to(c.root.resolve()).as_posix())
                       if c.contains(Path(str(p))) and Path(str(p)).is_file() else ""} for p in m["media"]]
    return jsonify(r)


# ------------------------------------------------------------------ GLEAPP's own GUI, pre-pointed at a data source
@app.get("/api/gleapp/gui")
def gleapp_gui_list():
    from .core import gleapp_ws
    c = case()
    jobs = [j for j in c.jobs(1000) if j["module"] == "gleapp"]
    running = {j["evidence"] for j in jobs if j["status"] in ("queued", "running")}
    return jsonify(installed=bool(tools.gleapp_source() or tools.gleapp_exe()), cases=gleapp_ws.find_cases(c),
                   running=sorted(running), evidence=[{"id": e["id"], "name": e["name"], "label": e["details"].get("label") or e["type"],
                                                       "path": e["path"]} for e in c.evidence_list()])


@app.post("/api/gleapp/gui")
def gleapp_gui_launch():
    """Open GLEAPP's window with its New case form filled in for this evidence (case folder in DFIR-AIO's
    output area, the evidence as source, every ingest option ticked); the examiner presses Create. Or reopen
    an existing GLEAPP case. The job stays open while GLEAPP's window is, then its results are imported."""
    import sys as _sys
    from .core.config import MODULES_DIR
    c = case()
    b = request.json or {}
    import sys as _sys2
    src, exe = tools.gleapp_source(), tools.gleapp_exe()
    if not src and not exe:
        return err("GLEAPP isn't installed: install it from the Tools page, or Locate… your GLEAPP.exe "
                   "(GLEAPP's Windows installer puts it in C:\\Program Files\\GLEAPP).")
    # a source checkout runs in GLEAPP's own Python; the packaged GLEAPP.exe runs in its web mode, shown in our window
    def base_argv(gcase):
        if src:
            return [src["python"], str(MODULES_DIR / "gleapp_launch.py"), "--gleapp-src", src["src"], "--case", gcase] + \
                (["--exe", exe] if exe else []), src["src"]
        return [_sys2.executable, str(MODULES_DIR / "gleapp_launch.py"), "--exe", exe, "--case", gcase], str(Path(exe).parent)
    if b.get("g"):                                    # reopen an existing case
        gpath = b["g"]
        from .core import gleapp_ws
        gc = next((x for x in gleapp_ws.find_cases(c) if x["path"] == gpath), None)
        if not gc:
            return err("Unknown GLEAPP case.")
        argv, cwd = base_argv(gpath)
        subprocess_popen(argv, cwd)
        return jsonify(ok=True, reopened=gpath)
    ev = _ev(b["ev"])
    outdir = c.output_dir(ev["id"], "gleapp")
    gcase = outdir / "gleapp_case"
    job = Job(f"GLEAPP (its own window) on {ev['id']} {ev['name']}", "gleapp", ev["id"], outdir,
              options={"gui": True, "source": ev["path"], "case": str(gcase), "mode": "source" if src else "GLEAPP.exe"})
    job.result["gleapp_case"] = str(gcase)
    argv, cwd = base_argv(str(gcase))
    job.steps.append(Step(argv + ["--source", ev["path"], "--ev", ev["id"],
                                  "--name", f"{c.info().get('number', '')} {ev['id']} {ev['name']}".strip(),
                                  "--examiner", c.examiner], "GLEAPP window (open until you close it)", cwd=cwd))
    jid = runner.submit(job)
    c.log("GLEAPP OPENED", f"{ev['id']} source={ev['path']} case={gcase}")
    return jsonify(job=jid, case=str(gcase))


def subprocess_popen(argv, cwd):
    import subprocess as _sp
    kw = {"creationflags": 0x00000008 | 0x00000200} if os.name == "nt" else {"start_new_session": True}
    _sp.Popen(argv, cwd=cwd, stdin=_sp.DEVNULL, stdout=_sp.DEVNULL, stderr=_sp.DEVNULL, close_fds=True, **kw)


# ------------------------------------------------------------------ VLC
@app.post("/api/vlc/open")
def vlc_open():
    c = case()
    b = request.json or {}
    if not tools.resolve("vlc")["installed"]:
        return err("VLC isn't installed or located yet (Tools → VLC media player → Install or Locate…).")
    p = _local(b)
    tools.launch("vlc", [str(p)])
    c.log("PLAYED IN VLC", f"{b.get('ev') or ''}:{b.get('node') or b.get('rel') or b.get('path')}")
    return jsonify(ok=True)


# ------------------------------------------------------------------ media thumbnails for Refined Results (Media)
MEDIA_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".heif", ".tif", ".tiff", ".avif",
             ".mp4", ".mov", ".m4v", ".3gp", ".avi", ".mkv", ".webm", ".wmv", ".m4a", ".mp3", ".amr", ".opus",
             ".wav", ".aac", ".caf", ".ogg"}


def _kind(ext):
    return "video" if ext in (".mp4", ".mov", ".m4v", ".3gp", ".avi", ".mkv", ".webm", ".wmv") else \
        "audio" if ext in (".m4a", ".mp3", ".amr", ".opus", ".wav", ".aac", ".caf", ".ogg") else "image"


@app.get("/api/artifacts/media_items")
def art_media_items():
    c = case()
    tid = int(request.args["tid"])
    m = c.store.table_meta(tid)
    if not m:
        return err("not found", 404)
    cols = m["columns"]
    with c.store.lock:
        rows = c.store.db.execute(f'SELECT * FROM "{m["tbl"]}" LIMIT 50000').fetchall()
    # media-set copies by (evidence, original path) and by path alone
    man_ev, man_p = {}, {}
    con = catalog.connect_ro(c)
    if con:
        try:
            for r in catalog.read_rows(con, "SELECT rel, ev, path, size FROM media_set"):
                man_ev[(r[1], r[2].lstrip("/"))] = (r[0], r[3])
                man_p.setdefault(r[2].lstrip("/").lower(), (r[0], r[3]))
        finally:
            con.close()
    evcol = next((x for x in cols if x.lower() in ("evidence", "source evidence")), None)
    pathy = [x for x in cols if re.search(r"(path|file|location|media|attachment|filename|name)", x, re.I)]
    # copies a tool made itself (e.g. SpecTacular's report_copy_path / report_preview_path) are the surest to exist
    pathy.sort(key=lambda x: 0 if re.search(r"(copy|preview|export|extracted|local)", x, re.I) else 1)
    rbase = [Path(x).parent if Path(x).suffix else Path(x) for x in (m.get("report"), m.get("source"), m.get("base_dir")) if x]
    out = []
    for r in rows:
        vals = dict(zip(cols, list(r)[1:]))
        hit = None
        for col in list(m.get("media_cols") or []) + pathy:
            v = vals.get(col)
            if not v or not isinstance(v, str):
                continue
            ext = os.path.splitext(v.split("?")[0])[1].lower()
            if ext not in MEDIA_EXT:
                continue
            p = Path(v)
            if not p.is_absolute():                      # relative to the tool's report / output folder
                p = next((b / v for b in rbase if (b / v).is_file()), p)
            if p.is_absolute() and p.is_file() and (c.contains(p) or any(_under(p, Path(e["path"])) for e in c.evidence_list())):
                hit = {"path": str(p), "size": p.stat().st_size, "src": {"path": str(p)}}
                break
            key = v.replace("\\", "/").lstrip("/")
            rel = man_ev.get((vals.get(evcol), key)) if evcol else None
            rel = rel or man_p.get(key.lower())
            if not rel:
                for k2, r2 in man_p.items():              # extraction prefixes differ (e.g. /private/var vs private/var)
                    if k2.endswith("/" + key.lower().split("/", 1)[-1]) and key.count("/") > 1:
                        rel = r2
                        break
            if rel:
                hit = {"path": v, "size": rel[1], "src": {"rel": rel[0]}}
                break
        if hit:
            ext = os.path.splitext(hit["path"])[1].lower()
            out.append({"rid": r[0], "path": hit["path"], "name": os.path.basename(hit["path"].replace("\\", "/")), "ext": ext.lstrip(".").upper(),
                        "kind": _kind(ext), "size": hit["size"] or 0, "src": hit["src"],
                        "label": " · ".join(str(vals[x])[:40] for x in cols[:3] if vals.get(x) not in (None, ""))})
    return jsonify(items=out, total_rows=len(rows))


@app.get("/api/thumb")
def any_thumb():
    """Thumbnail of a local file inside the case or an evidence folder, or of a media-set copy."""
    c = case()
    if request.args.get("rel"):
        return media_thumb()
    p = _local(request.args)
    tdir = c.root / "cache" / "athumbs"
    tdir.mkdir(parents=True, exist_ok=True)
    import hashlib as _h
    out = tdir / (_h.sha1(str(p).encode()).hexdigest() + ".jpg")
    if not out.exists():
        try:
            from PIL import Image, ImageOps
            try:
                import pillow_heif
                pillow_heif.register_heif_opener()
            except Exception:  # noqa: BLE001
                pass
            with Image.open(p) as im:
                im = ImageOps.exif_transpose(im).convert("RGB")
                im.thumbnail((360, 360))
                im.save(out, "JPEG", quality=80)
        except Exception:  # noqa: BLE001
            abort(404)
    return send_file(out, max_age=86400)


@app.get("/api/rawfile")
def any_raw():
    p = _local(request.args)
    import mimetypes as _mt
    return send_file(p, conditional=True, mimetype=_mt.guess_type(p.name)[0] or "application/octet-stream")
