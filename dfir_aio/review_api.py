"""API for the review workspace: dashboard, artifact explorer, universal search, file tree,
SQL workbench, media metadata, GLEAPP workspace, and the newer acquisition tools."""
from __future__ import annotations

import hashlib
import json
import mimetypes
import re
import threading
import time
from pathlib import Path

from flask import abort, jsonify, request, send_file

from .core import acquire, catalog, fsview, gleapp_ws, importers, insight, mediameta, modules, sqlwb, tools
from .core.artifacts import iso, sql_ident
from .core.jobs import Job, Step, runner
from .server import app, case, err, STATE


# ------------------------------------------------------------------ import hook
_conn_timer = None
_conn_lock = threading.Lock()


def _schedule_connections(c):
    """Debounced rebuild of the Connections entity index + cross-tool corroboration table so that
    results from tools run LATER fold into the corroboration counts automatically. A burst of imports
    coalesces into a single rebuild a few seconds after the last one finishes."""
    import io
    global _conn_timer

    def run():
        try:
            insight.build(c.store, io.StringIO())
        except Exception:
            import traceback
            traceback.print_exc()

    with _conn_lock:
        if _conn_timer is not None:
            _conn_timer.cancel()
        _conn_timer = threading.Timer(6.0, run)
        _conn_timer.daemon = True
        _conn_timer.start()


def _post_import(c, jid):
    j = c.job(jid)
    if not j or j["module"] not in importers.IMPORTERS:
        return
    with open(j["log"], "a", encoding="utf-8") as log:
        importers.import_job(c, c.store, j, log=log)
    _schedule_connections(c)


runner.post_hooks.append(_post_import)


def import_pending_async(c):
    def run():
        try:
            importers.import_pending(c, c.store)
        except Exception:
            import traceback
            traceback.print_exc()
    threading.Thread(target=run, daemon=True).start()


@app.post("/api/artifacts/reimport")
def artifacts_reimport():
    c = case()
    jid = (request.json or {}).get("job")
    jobs = [c.job(int(jid))] if jid else [j for j in c.jobs(5000) if j["status"] == "done"]
    n = 0
    for j in jobs:
        if j and j["module"] in importers.IMPORTERS:
            n += importers.import_job(c, c.store, j, force=True)
    c.log("ARTIFACTS REIMPORTED", f"{len(jobs)} job(s), {n} rows")
    return jsonify(rows=n)


# ------------------------------------------------------------------ dashboard
@app.get("/api/dashboard")
def dashboard():
    c = case()
    st = c.store.stats()
    evs = c.evidence_list()
    per_ev = {r["evidence"]: r for r in st["by_evidence"]}
    jobs = c.jobs(500)
    # media counts from the file catalog (no GLEAPP dependency)
    media = {"pictures": 0, "videos": 0, "gps": 0, "files": 0}
    mcon = catalog.connect_ro(c)
    if mcon:
        try:
            for cat, n in catalog.read_rows(mcon, "SELECT category, COUNT(*) FROM files WHERE category IN ('Pictures','Videos') GROUP BY category"):
                if cat == "Pictures":
                    media["pictures"] = n
                elif cat == "Videos":
                    media["videos"] = n
            g = catalog.read_rows(mcon, "SELECT COUNT(*) FROM media_exif WHERE lat IS NOT NULL")
            media["gps"] = g[0][0] if g else 0
        finally:
            mcon.close()
    media["files"] = media["pictures"] + media["videos"]
    ai = {"indexed": 0, "flagged": 0}
    for o in modules.outputs_for(c):
        if o["module"] == "clip":
            try:
                m = json.loads((Path(o["outdir"]) / "meta.json").read_text("utf-8"))
                ai["indexed"] += m.get("items", 0)
                ai["flagged"] += m.get("ai_flagged", 0)
            except Exception:
                pass
    grp = {g["grp"]: g for g in st["by_group"]}
    return jsonify(
        case=c.info(), stats=st, histogram=c.store.histogram(70),
        evidence=[{**{k: e[k] for k in ("id", "name", "type", "size", "hash_status", "source", "sha256", "md5")},
                   "label": e["details"].get("label") or e["type"],
                   "artifacts": per_ev.get(e["id"], {}).get("rows", 0)} for e in evs],
        jobs={"total": len(jobs), "running": sum(j["status"] == "running" for j in jobs),
              "queued": sum(j["status"] == "queued" for j in jobs), "failed": sum(j["status"] == "failed" for j in jobs),
              "done": sum(j["status"] == "done" for j in jobs)},
        media=media, media_files=media["files"], ai=ai,
        detections=grp.get("Detections & Alerts", {}).get("rows", 0),
        keyword_hits=grp.get("Keyword Search", {}).get("rows", 0),
        tagged=c.store.tagged()[:8])


MOBILE_TYPES = {"ios_ffs", "ios_backup", "android_ffs", "ufdr"}
COMPUTER_TYPES = {"disk_image", "logical_image", "windows_triage", "computer_fs", "macos_fs"}
_TIME_RE = re.compile(r"time|date|timestamp|created|visit|start|when|seen", re.I)


def _domain(u):
    if not u:
        return ""
    s = str(u).strip()
    m = re.match(r"[a-z]+://([^/]+)", s, re.I) or re.match(r"([a-z0-9.-]+\.[a-z]{2,})", s, re.I)
    host = (m.group(1) if m else s).lower().split("@")[-1].split(":")[0]
    return host[4:] if host.startswith("www.") else host


def _clean_label(v):
    """Tidy a raw artifact value for use as a chart label. Resolves/skirts Windows INF indirection strings
    like '@usb.inf,%usb\\composite.devicedesc%;USB Composite Device' (an unresolved FriendlyName pointer):
    keep the human text after the final ';', and if nothing readable remains, drop it entirely."""
    s = " ".join(str(v).split())
    if s.startswith("@") and ".inf" in s.lower():
        s = s.rsplit(";", 1)[-1].strip() if ";" in s else ""
        if not s or s.startswith("@") or "%" in s or ".inf" in s.lower():
            return None
    return s


def _search_term(u):
    m = re.search(r"[?&](?:q|query|p|search_query|text)=([^&]+)", str(u or ""))
    if not m:
        return ""
    import urllib.parse
    return urllib.parse.unquote_plus(m.group(1))[:60]


@app.get("/api/dashboard/insights")
def dashboard_insights():
    c = case()
    s = c.store
    evtype = {e["id"]: e["type"] for e in c.evidence_list()}
    with s.lock:
        tabs = [dict(r) for r in s.db.execute(
            "SELECT id, tbl, name, grp, category, tool, rows, evidence, columns, time_cols FROM tables WHERE rows>0")]
    for t in tabs:
        t["columns"] = json.loads(t["columns"] or "[]")
        t["time_cols"] = json.loads(t["time_cols"] or "[]")

    def q(sql, args=()):
        with s.lock:
            try:
                return s.db.execute(sql, args).fetchall()
            except Exception:  # noqa: BLE001
                return []

    def pick(cols, *res):
        for rx in res:
            for col in cols:
                if rx.search(col):
                    return col
        return None

    def identmap(t):
        """Map each DISPLAY column name (what the registry/regexes use) to the real snake_case SQL column
        the store created (sql_ident, with the same de-dup). Without this, SELECT "Search Term" hits a column
        that doesn't exist and SQLite silently returns the quoted name as a string literal for every row -
        which is why header text like "Search Term"/"Target Path"/"Device Description" showed up as values."""
        m = t.get("_idents")
        if m is None:
            used = set()
            m = {c: sql_ident(c, used) for c in t["columns"]}
            t["_idents"] = m
        return m

    def realcol(t, display):
        return identmap(t).get(display) if display else None

    def tables_for(scope, name_re=None, cat_re=None, grp_re=None, exclude_re=None):
        want = MOBILE_TYPES if scope == "mobile" else COMPUTER_TYPES
        out = []
        for t in tabs:
            if evtype.get(t["evidence"]) not in want:
                continue
            hay = f"{t['name']} | {t['category']} | {t['grp']}"
            if exclude_re and exclude_re.search(hay):
                continue
            if (name_re and name_re.search(t["name"] or "")) or (cat_re and cat_re.search(t["category"] or "")) \
                    or (grp_re and grp_re.search(t["grp"] or "")):
                out.append(t)
        return sorted(out, key=lambda x: -x["rows"])

    def count_chart(scope, colres, name_re=None, cat_re=None, grp_re=None, exclude_re=None, limit=10,
                    domain=False, weight_re=None, drop=("", "me", "unknown", "none", "null", "0")):
        agg, src = {}, 0
        for t in tables_for(scope, name_re, cat_re, grp_re, exclude_re)[:15]:
            col = pick(t["columns"], *colres)
            if not col:
                continue
            rcol = realcol(t, col)
            wcol = pick(t["columns"], weight_re) if weight_re else None
            rwcol = realcol(t, wcol) if wcol else None
            src += 1
            sel = f'SELECT "{rcol}"' + (f', "{rwcol}"' if rwcol else "") + f' FROM "{t["tbl"]}"'
            for row in q(sel):
                v = row[0]
                if v is None:
                    continue
                label = _domain(v) if domain else _clean_label(v)
                if not label:
                    continue
                label = label[:45]
                if label.lower() in drop:
                    continue
                w = 1
                if wcol and row[1] not in (None, ""):
                    try:
                        w = max(1, int(float(row[1])))
                    except (ValueError, TypeError):
                        w = 1
                agg[label] = agg.get(label, 0) + w
        rows = sorted(({"label": k, "count": v} for k, v in agg.items()), key=lambda x: -x["count"])[:limit]
        return rows

    def recent_chart(scope, labelres, name_re=None, cat_re=None, grp_re=None, exclude_re=None, limit=5, transform=None):
        items = []
        for t in tables_for(scope, name_re, cat_re, grp_re, exclude_re)[:15]:
            lcol = pick(t["columns"], *labelres)
            if not lcol:
                continue
            rlcol = realcol(t, lcol)
            tcol = (t["time_cols"][0] if t["time_cols"] else None) or pick(t["columns"], _TIME_RE)
            rtcol = realcol(t, tcol) if tcol else None
            sel = f'SELECT "{rlcol}"' + (f', "{rtcol}"' if rtcol else ", NULL") + f' FROM "{t["tbl"]}"'
            if rtcol:
                sel += f' ORDER BY "{rtcol}" DESC'
            sel += " LIMIT 200"
            for row in q(sel):
                val = row[0]
                if transform:
                    val = transform(val)
                if val is None or str(val).strip() == "":
                    continue
                items.append({"label": " ".join(str(val).split())[:70], "time": str(row[1] or "")})
        items.sort(key=lambda x: x["time"], reverse=True)
        seen, out = set(), []
        for it in items:
            k = it["label"].lower()
            if k in seen:
                continue
            seen.add(k)
            out.append(it)
            if len(out) >= limit:
                break
        return out

    def geo_recent(scope, limit=5):
        want = MOBILE_TYPES if scope == "mobile" else COMPUTER_TYPES
        tids = [t["id"] for t in tabs if evtype.get(t["evidence"]) in want]
        if not tids:
            return []
        rows = q(f"SELECT lat, lon, ts FROM geo WHERE tid IN ({','.join('?' * len(tids))}) AND ts>0 "
                 f"ORDER BY ts DESC LIMIT ?", tids + [limit])
        out = []
        for lat, lon, ts in rows:
            out.append({"label": f"{lat:.5f}, {lon:.5f}", "time": iso(ts) if ts else "", "lat": lat, "lon": lon})
        return out

    has_mobile = any(t in MOBILE_TYPES for t in evtype.values())
    has_computer = any(t in COMPUTER_TYPES for t in evtype.values())
    # Browser HISTORY only (Safari, Chrome, Edge, Firefox, Brave...), combined — not caches/favicons/search/metadata.
    web_name = re.compile(r"\b(history|browsing history|web visits?)\b", re.I)
    web_excl = re.compile(r"favicon|cache|cached|bookmark|tabs?\b|tags|search|cookie|relationship|observed|domain rel|"
                          r"operating date|download|media|app store|spotlight|biome|webkit|knowledge|siri|notification|"
                          r"navigations|request", re.I)
    web_col = [re.compile(r"^url$|^visited url$|request url|page url|^host$|^domain$", re.I)]
    # Real SMS / chat-app message logs only — exclude Biome and other metadata tables.
    msg_name = re.compile(r"\bsms\b|imessage|whatsapp|telegram|\bsignal\b|messenger|snapchat|instagram|wechat|viber|"
                          r"\bkik\b|\bline\b|\bmessages?\b|\bchats?\b", re.I)
    msg_excl = re.compile(r"biome|notification|read\b|retention|autonaming|discoverab|suggest|siri|proactive|share sheet|"
                          r"duet|knowledge|setting|signals|feedback|\bcontact\b|harvest|intelligence|interaction", re.I)
    msg_col = [re.compile(r"chat contact id|chat participants|^sender$|^recipient$|^from$|^handle$|^number$|^address$|"
                          r"^contact$|party|counterpart", re.I)]
    call_name = re.compile(r"call history|call log|\bcalls?\b", re.I)
    call_excl = re.compile(r"notification|biome|setting|duration bucket", re.I)
    call_col = [re.compile(r"display name|phone number|^number$|^contact$|caller|^name$|party", re.I)]
    out = {"has_mobile": has_mobile, "has_computer": has_computer, "mobile": {}, "computer": {}}
    if has_mobile:
        out["mobile"] = {
            "messaged": count_chart("mobile", msg_col, cat_re=msg_name, name_re=msg_name, exclude_re=msg_excl, limit=10),
            "called": count_chart("mobile", call_col, cat_re=call_name, name_re=call_name, exclude_re=call_excl, limit=10),
            "websites": count_chart("mobile", web_col, name_re=web_name, exclude_re=web_excl,
                                    limit=10, domain=True, weight_re=re.compile(r"visit count", re.I)),
            "locations": geo_recent("mobile", 5),
        }
    if has_computer:
        out["computer"] = {
            "websites": count_chart("computer", web_col, name_re=web_name, exclude_re=web_excl,
                                    limit=5, domain=True, weight_re=re.compile(r"visit count", re.I)),
            "searches": recent_chart("computer", [re.compile(r"search term|^term$|query|keyword|search text", re.I)],
                                     name_re=re.compile(r"search", re.I), exclude_re=re.compile(r"app store", re.I), limit=5),
            "downloads": recent_chart("computer", [re.compile(r"file ?name|target|download|saved|path|^url$", re.I)],
                                      name_re=re.compile(r"download", re.I), limit=5),
            "usb": count_chart("computer", [re.compile(r"friendly ?name", re.I),
                                            re.compile(r"^product$|device name|model", re.I),
                                            re.compile(r"description", re.I), re.compile(r"serial", re.I)],
                               name_re=re.compile(r"usb", re.I), limit=5),
        }
    return jsonify(out)


_dev_lock = threading.Lock()


@app.get("/api/browsercreds")
def browser_creds():
    """Usernames and passwords recovered from browsers: parser records + located credential stores (nothing decrypted)."""
    from .core import browsercreds
    return jsonify(browsercreds.summary(case()))


@app.post("/api/browserdecrypt")
def browser_decrypt():
    """Offline-decrypt Chrome/Edge saved passwords with the examiner-supplied Windows account password.
    Examiner-gated; plaintext is returned for display only and is not written into the case."""
    from .core import browsercreds
    c = case()
    b = request.json or {}
    pw = b.get("password") or ""
    if not pw:
        return err(RuntimeError("Enter the user's Windows account password to decrypt Chromium passwords."))
    (c.root / "logs").mkdir(parents=True, exist_ok=True)
    log = open(c.root / "logs" / "browserdecrypt.log", "a", encoding="utf-8")
    try:
        r = browsercreds.decrypt_chromium(c, pw, log=log)
    except RuntimeError as e:
        return err(e)
    finally:
        if log:
            log.close()
    c.log("BROWSER PASSWORDS DECRYPTED",
          f"{r['stats']['decrypted']}/{r['stats']['total']} Chromium passwords across {r['stats']['profiles']} profile(s)")
    return jsonify(r)


@app.route("/api/devices", methods=["GET", "POST"])
def devices():
    """Identified Device: identifiers per evidence source (LEAPP device info, registry, plists, build.prop, accounts)."""
    from .core import devinfo
    c = case()
    refresh = request.method == "POST"
    with _dev_lock:
        log = open(c.root / "logs" / "devinfo.log", "a", encoding="utf-8") if (c.root / "logs").is_dir() else None
        try:
            d = devinfo.identify(c, refresh=refresh, log=log)
        finally:
            if log:
                log.close()
    if refresh:
        c.log("IDENTIFIED DEVICE REFRESHED", f"{sum(len(x['items']) for x in d['devices'])} identifier(s)")
    return jsonify(d)


# ------------------------------------------------------------------ artifacts explorer
@app.get("/api/artifacts/tree")
def artifacts_tree():
    return jsonify(groups=case().store.tree(request.args.get("evidence") or None))


@app.get("/api/artifacts/rows")
def artifacts_rows():
    a = request.args
    r = case().store.rows(int(a["tid"]), int(a.get("offset", 0)), int(a.get("limit", 100)), a.get("q", ""),
                          a.get("sort") if a.get("sort") not in (None, "") else None, a.get("desc") == "1",
                          a.get("tagged") == "1")
    r["meta"] = _meta_public(r.get("meta"))
    return jsonify(r)


def _meta_public(m):
    if not m:
        return m
    c = case()
    out = dict(m)
    if m.get("report") and c.contains(Path(m["report"])):
        out["report_url"] = "/case/" + Path(m["report"]).resolve().relative_to(c.root.resolve()).as_posix()
    return out


@app.get("/api/artifacts/row")
def artifacts_row():
    c = case()
    r = c.store.row(int(request.args["tid"]), int(request.args["rid"]))
    if not r:
        return err("not found", 404)
    r["meta"] = _meta_public(r["meta"])
    media = []
    for col in r["meta"].get("media_cols") or []:
        v = r["values"].get(col)
        if v and c.contains(Path(str(v))) and Path(str(v)).is_file():
            media.append({"column": col, "url": "/case/" + Path(v).resolve().relative_to(c.root.resolve()).as_posix(),
                          "path": v})
    r["media"] = media
    return jsonify(r)


@app.post("/api/artifacts/tag")
def artifacts_tag():
    c = case()
    b = request.json or {}
    c.store.tag(int(b["tid"]), int(b["rid"]), b.get("tag") or "Bookmark", b.get("note", ""), c.examiner,
                remove=bool(b.get("remove")))
    c.log("ARTIFACT UNTAGGED" if b.get("remove") else "ARTIFACT TAGGED",
          f"table {b['tid']} row {b['rid']} [{b.get('tag') or 'Bookmark'}] {b.get('note', '')}")
    return jsonify(ok=True)


@app.get("/api/artifacts/tagged")
def artifacts_tagged():
    return jsonify(items=case().store.tagged())


@app.get("/api/artifacts/timeline")
def artifacts_timeline():
    a = request.args
    return jsonify(case().store.timeline(a.get("start") or None, a.get("end") or None, int(a.get("offset", 0)),
                                         int(a.get("limit", 200)), a.get("q", ""), a.get("evidence") or None,
                                         a.get("group") or None))


@app.get("/api/artifacts/histogram")
def artifacts_histogram():
    return jsonify(case().store.histogram(int(request.args.get("buckets", 70)), request.args.get("evidence") or None))


@app.get("/api/artifacts/geo")
def artifacts_geo():
    return jsonify(points=case().store.geo_points())


@app.post("/api/artifacts/geo/kml")
def artifacts_geo_kml():
    c = case()
    pts = c.store.geo_points(100000)
    from xml.sax.saxutils import escape
    body = "".join(f"<Placemark><name>{escape(p['artifact'])}</name><description>{escape(p['evidence'])} "
                   f"{escape(p['time'])}</description><TimeStamp><when>{escape(p['time'].replace(' ', 'T'))}Z</when>"
                   f"</TimeStamp><Point><coordinates>{p['lon']},{p['lat']}</coordinates></Point></Placemark>"
                   if p["time"] else
                   f"<Placemark><name>{escape(p['artifact'])}</name><Point><coordinates>{p['lon']},{p['lat']}"
                   f"</coordinates></Point></Placemark>" for p in pts)
    dest = c.root / "exports" / f"locations_{time.strftime('%Y%m%d_%H%M%S')}.kml"
    dest.write_text('<?xml version="1.0" encoding="UTF-8"?><kml xmlns="http://www.opengis.net/kml/2.2"><Document>'
                    f"<name>{escape(c.info().get('number', ''))} locations</name>{body}</Document></kml>", "utf-8")
    c.log("LOCATIONS EXPORTED", f"{len(pts)} points -> {dest}")
    return jsonify(path=str(dest), count=len(pts))


# ------------------------------------------------------------------ universal search
@app.get("/api/search")
def universal_search():
    c = case()
    q = (request.args.get("q") or "").strip()
    if not q:
        return jsonify(groups=[], files=[], total=0)
    res = c.store.search(q)
    files = []
    from .core import catalog as _cat
    con = _cat.connect(c) if len(q) >= 2 else None
    if con:
        try:
            for r in con.execute("SELECT id, ev, node, name, path, category, type, size, deleted, carved FROM files "
                                 "WHERE name LIKE ? OR path LIKE ? OR md5=? OR sha1=? OR sha256=? LIMIT 300",
                                 (f"%{q}%", f"%{q}%", q.lower(), q.lower(), q.lower())):
                files.append({"name": r["name"], "node": r["node"], "path": r["path"], "dir": False, "evidence": r["ev"],
                              "evidence_name": "", "category": r["category"], "type": r["type"], "size": r["size"],
                              "deleted": r["deleted"], "carved": r["carved"], "catalog_id": r["id"]})
        finally:
            con.close()
    if not files and len(q) >= 3 and request.args.get("files", "1") == "1":
        for e in c.evidence_list():
            if e.get("kind") == "image":
                continue
            try:
                for f in fsview.search_names(e, q, limit=60):
                    files.append({**f, "evidence": e["id"], "evidence_name": e["name"]})
            except Exception:
                pass
            if len(files) >= 300:
                break
    res["files"] = files
    return jsonify(res)


# ------------------------------------------------------------------ file tree
def _ev(eid):
    e = case().evidence(eid)
    if not e:
        abort(404)
    return e


@app.get("/api/fs/list")
def fs_list():
    try:
        return jsonify(entries=fsview.listdir(_ev(request.args["ev"]), request.args.get("node", "")))
    except fsview.FsError as e:
        return err(e)


@app.get("/api/fs/info")
def fs_info():
    c = case()
    ev = _ev(request.args["ev"])
    node = request.args["node"]
    name = request.args.get("name") or node.rsplit("/", 1)[-1]
    try:
        p = fsview.materialize(c, ev, node)
        d = fsview.describe(p, name)
        if d["kind"] in ("image", "video", "audio") or Path(name).suffix.lower() in mediameta.IMAGE_EXT | mediameta.VIDEO_EXT:
            d["meta"] = mediameta.metadata(p, name)
        d["local"] = str(p)
        return jsonify(d)
    except fsview.FsError as e:
        return err(e)


@app.get("/api/fs/raw")
def fs_raw():
    c = case()
    ev = _ev(request.args["ev"])
    node = request.args["node"]
    name = request.args.get("name") or node.rsplit("/", 1)[-1] or "file"
    try:
        p = fsview.materialize(c, ev, node)
    except fsview.FsError as e:
        return err(e)
    dl = request.args.get("dl") == "1"
    if dl:
        c.log("FILE EXPORTED", f"{ev['id']}:{node}")
    return send_file(p, as_attachment=dl, download_name=Path(name).name,
                     mimetype=mimetypes.guess_type(name)[0] or "application/octet-stream", conditional=True)


@app.post("/api/fs/export")
def fs_export():
    c = case()
    b = request.json or {}
    ev = _ev(b["ev"])
    p = fsview.materialize(c, ev, b["node"])
    dest_dir = c.root / "exports" / "files" / ev["id"]
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = Path(b.get("name") or Path(b["node"]).name).name
    dest = dest_dir / name
    i = 2
    while dest.exists():
        dest = dest_dir / f"{Path(name).stem}_{i}{Path(name).suffix}"
        i += 1
    import shutil
    shutil.copy2(p, dest)
    h = fsview.file_hashes(dest)
    c.log("FILE EXPORTED", f"{ev['id']}:{b['node']} -> {dest} MD5 {h['md5']} SHA256 {h['sha256']}")
    return jsonify(path=str(dest), **h)


@app.get("/api/fs/hash")
def fs_hash():
    c = case()
    p = fsview.materialize(c, _ev(request.args["ev"]), request.args["node"])
    return jsonify(fsview.file_hashes(p))


@app.get("/api/fs/find")
def fs_find():
    return jsonify(results=fsview.search_names(_ev(request.args["ev"]), request.args.get("q", ""), 500))


# ------------------------------------------------------------------ media metadata (CLIP items, any case file)
@app.get("/api/media/meta")
def media_meta():
    c = case()
    p = Path(request.args.get("path", ""))
    ok = p.is_file() and (c.contains(p) or any(_under(p, Path(e["path"])) for e in c.evidence_list()))
    if not ok:
        return err("not found", 404)
    return jsonify(mediameta.metadata(p, request.args.get("name") or p.name))


def _under(p: Path, root: Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


# ------------------------------------------------------------------ SQL workbench
@app.get("/api/sql/sources")
def sql_sources():
    c = case()
    out = [{"kind": "artifacts", "label": "Case artifact database (all tools, joinable)", "path": str(c.store.path)}]
    for o in modules.outputs_for(c):
        od = Path(o["outdir"])
        for pat, label in (("**/_lava_artifacts.db", "LEAPP artifacts"),
                           ("**/case.gleapp", "GLEAPP case")):
            for p in list(od.glob(pat))[:3]:
                out.append({"kind": "tool", "label": f"{label} — {o['title']}", "path": str(p)})
    return jsonify(sources=out, sessions=[{"id": s["id"], "label": s["label"]} for s in sqlwb.SESSIONS.values()])


@app.post("/api/sql/open")
def sql_open():
    c = case()
    b = request.json or {}
    try:
        if b.get("kind") == "artifacts":
            s = sqlwb.open_session(str(c.store.path), "Case artifact database", c.root / "cache", copy=False)
        elif b.get("ev"):
            ev = _ev(b["ev"])
            p = fsview.materialize(c, ev, b["node"])
            sib = []
            if ev.get("kind") not in ("dir",) and not Path(ev["path"]).is_dir():
                # pull -wal / -shm siblings out of the archive too, when present
                for ext in ("-wal", "-shm"):
                    try:
                        sp = fsview.materialize(c, ev, b["node"] + ext)
                        target = p.with_name(p.name + ext)
                        if sp != target:
                            import shutil
                            shutil.copy2(sp, target)
                        sib.append(ext)
                    except Exception:
                        pass
            s = sqlwb.open_session(str(p), b.get("label") or Path(b["node"]).name, c.root / "cache")
        else:
            p = Path(b.get("path", ""))
            if not (c.contains(p) or any(_under(p, Path(e["path"])) for e in c.evidence_list())):
                return err("Open databases from the case, its evidence, or tool outputs.")
            s = sqlwb.open_session(str(p), b.get("label") or p.name, c.root / "cache", copy=not c.contains(p) or
                                   p.name != "artifacts.db")
        c.log("SQL DATABASE OPENED", s["label"])
        return jsonify(sqlwb.schema(s["id"]))
    except (sqlwb.SqlError, fsview.FsError) as e:
        return err(e)


@app.get("/api/sql/schema")
def sql_schema():
    try:
        return jsonify(sqlwb.schema(request.args["s"]))
    except sqlwb.SqlError as e:
        return err(e)


@app.post("/api/sql/query")
def sql_query():
    b = request.json or {}
    try:
        return jsonify(sqlwb.query(b["s"], b.get("sql", ""), int(b.get("limit", 1000))))
    except sqlwb.SqlError as e:
        return err(e)


@app.post("/api/sql/attach")
def sql_attach():
    c = case()
    b = request.json or {}
    try:
        if b.get("kind") == "artifacts":
            path, copy = str(c.store.path), False
        elif b.get("ev"):
            path, copy = str(fsview.materialize(c, _ev(b["ev"]), b["node"])), True
        else:
            p = Path(b.get("path", ""))
            if not (c.contains(p) or any(_under(p, Path(e["path"])) for e in c.evidence_list())):
                return err("Attach databases from the case, its evidence, or tool outputs.")
            path, copy = str(p), True
        return jsonify(sqlwb.attach(b["s"], path, b.get("alias", "db2"), copy=copy))
    except (sqlwb.SqlError, fsview.FsError, OSError) as e:
        return err(e)


@app.post("/api/sql/export")
def sql_export():
    c = case()
    b = request.json or {}
    dest = c.root / "exports" / f"query_{time.strftime('%Y%m%d_%H%M%S')}.csv"
    try:
        n = sqlwb.export_csv(b["s"], b["sql"], dest)
    except (sqlwb.SqlError, Exception) as e:
        return err(e)
    (dest.with_suffix(".sql")).write_text(b["sql"], "utf-8")
    c.log("SQL QUERY EXPORTED", f"{n} rows -> {dest}")
    return jsonify(path=str(dest), rows=n)


# ------------------------------------------------------------------ GLEAPP workspace
def _gcase(path: str) -> gleapp_ws.GCase:
    c = case()
    if path not in {g["path"] for g in gleapp_ws.find_cases(c)}:
        abort(404)
    return gleapp_ws.GCase(path)


@app.get("/api/gleapp/cases")
def gleapp_cases():
    return jsonify(cases=gleapp_ws.find_cases(case()), installed=tools.resolve("gleapp")["installed"])


@app.get("/api/gleapp/overview")
def gleapp_overview():
    g = _gcase(request.args["g"])
    try:
        return jsonify(facets=g.facets(), categories=g.categories(), flags=g.flags(), triage=gleapp_ws.TRIAGE,
                       origins=gleapp_ws.ORIGINS, sources=g.sources())
    finally:
        g.close()


@app.post("/api/gleapp/items")
def gleapp_items():
    b = request.json or {}
    g = _gcase(b["g"])
    try:
        return jsonify(g.items(b.get("filters") or {}, int(b.get("offset", 0)), int(b.get("limit", 120))))
    finally:
        g.close()


@app.get("/api/gleapp/item")
def gleapp_item():
    g = _gcase(request.args["g"])
    try:
        d = g.detail(int(request.args["id"]))
    finally:
        g.close()
    p = Path(d.get("path") or "")
    if p.is_file():
        try:
            d["meta"] = mediameta.metadata(p, d["name"])
        except Exception:
            pass
    return jsonify(d)


@app.get("/api/gleapp/similar")
def gleapp_similar():
    g = _gcase(request.args["g"])
    try:
        return jsonify(items=g.similar(int(request.args["id"]), int(request.args.get("t", 12))))
    finally:
        g.close()


@app.get("/api/gleapp/thumb")
def gleapp_thumb():
    root = Path(request.args["g"])
    if str(root) not in {g["path"] for g in gleapp_ws.find_cases(case())}:
        abort(404)
    p = (root / "thumbs" / request.args["f"]).resolve()
    if not _under(p, root / "thumbs") or not p.is_file():
        abort(404)
    return send_file(p, max_age=3600)


@app.get("/api/gleapp/file")
def gleapp_file():
    c = case()
    gpath = request.args["g"]
    g = _gcase(gpath)
    try:
        r = g.con.execute("SELECT path, orig_path, rel_path, thumb FROM files WHERE id=?", (int(request.args["id"]),)).fetchone()
    finally:
        g.close()
    if not r:
        abort(404)
    p = Path(r["path"] or "")
    if p.is_file():
        return send_file(p, conditional=True)
    # reference-mode archive source: read the member through the evidence it came from
    gc = next((x for x in gleapp_ws.find_cases(c) if x["path"] == gpath), None)
    ev = c.evidence(gc["evidence"]) if gc else None
    if ev:
        for node in (r["orig_path"], r["rel_path"]):
            if not node:
                continue
            try:
                return send_file(fsview.materialize(c, ev, node.lstrip("/")), conditional=True)
            except Exception:
                continue
    if r["thumb"]:
        return send_file(Path(gpath) / "thumbs" / r["thumb"])
    abort(404)


@app.post("/api/gleapp/action")
def gleapp_action():
    c = case()
    b = request.json or {}
    g = _gcase(b["g"])
    who = c.examiner
    ids = b.get("ids") or []
    try:
        act = b["action"]
        if act == "category":
            n = g.set_category(ids, int(b["value"]), who, with_group=b.get("with_group", True))
        elif act == "reviewed":
            n = g.set_reviewed(ids, bool(b.get("value", True)), who)
        elif act == "triage":
            n = g.set_triage(ids, b.get("value"), who)
        elif act == "notes":
            g.set_notes(int(ids[0]), b.get("value", ""), who)
            n = 1
        elif act == "flag":
            n = g.set_flag(ids, int(b["value"]), bool(b.get("on", True)), who)
        elif act == "add_flag":
            code = g.add_flag(b.get("name") or "Flag", b.get("color") or "#e67e22", who)
            return jsonify(code=code, flags=g.flags())
        else:
            return err("unknown action")
    except RuntimeError as e:
        return err(e)
    finally:
        g.close()
    c.log(f"GLEAPP {act.upper()}", f"{n} file(s) value={b.get('value')} case={Path(b['g']).parent.name}")
    return jsonify(count=n)


@app.get("/api/gleapp/audit")
def gleapp_audit():
    g = _gcase(request.args["g"])
    try:
        return jsonify(entries=g.audit_log())
    finally:
        g.close()


@app.get("/api/gleapp/geo")
def gleapp_geo():
    g = _gcase(request.args["g"])
    try:
        return jsonify(points=g.geo())
    finally:
        g.close()


@app.post("/api/gleapp/job")
def gleapp_job():
    """Run GLEAPP commands on an existing GLEAPP case: add source, process, screen, hash set, report, carve."""
    c = case()
    b = request.json or {}
    gpath = b["g"]
    _gcase(gpath).close()
    t = tools.resolve("gleapp")
    if not t["installed"]:
        return err("GLEAPP isn't installed (Tools page).")
    gc = next(x for x in gleapp_ws.find_cases(c) if x["path"] == gpath)
    base = [t["python"], t["path"], "-c", gpath, "--examiner", c.examiner]
    cwd = str(Path(t["path"]).parent)
    op = b.get("op")
    out = Path(gpath).parent / f"gleapp_{op}_{time.strftime('%Y%m%d_%H%M%S')}"
    job = Job(f"GLEAPP {op} ({gc['evidence']})", "gleapp_op", gc["evidence"], out, options={"op": op})
    if op == "add_source":
        ev = _ev(b["evidence"])
        argv = base + ["ingest", ev["path"]]
        if b.get("stage"):
            argv.append("--stage")
        job.steps.append(Step(argv, f"ingest {ev['id']}", cwd=cwd))
        job.title = f"GLEAPP add {ev['id']} to {gc['evidence']} case"
    elif op == "process":
        job.steps.append(Step(base + ["process", "--force"] if b.get("force") else base + ["process"], "process", cwd=cwd))
    elif op == "screen":
        job.steps.append(Step(base + ["screen"], "face/skin screening", cwd=cwd))
    elif op == "hashset":
        for p in [x.strip().strip('"') for x in (b.get("files") or "").splitlines() if x.strip()]:
            job.steps.append(Step(base + ["hashset", p, "--kind", b.get("kind") or "known"], f"hash list {Path(p).name}",
                                  cwd=cwd))
        job.steps.append(Step(base + ["process"], "match against the new lists", cwd=cwd))
    elif op == "report":
        fmts = [f for f in (b.get("formats") or "html csv").split() if f in ("csv", "json", "html", "kml", "md5", "vic", "lava")]
        argv = base + ["report", "--format", *(fmts or ["html"]), "--scope", b.get("scope") or "all"]
        for flag in ("no_media", "no_maps", "thumbs_only"):
            if b.get(flag):
                argv.append("--" + flag.replace("_", "-"))
        job.steps.append(Step(argv, "report", cwd=cwd))
    elif op == "carve":
        name = b.get("source")
        if not name:
            return err("Choose which image source to carve.")
        argv = base + ["source", "carve", name] + (["--unallocated-only"] if b.get("unallocated_only", True) else [])
        job.steps.append(Step(argv, "carve", cwd=cwd))
    else:
        return err("unknown operation")

    def reimport(job, log, gjob=gc["job"]):
        j = c.job(gjob)
        if j:
            importers.import_job(c, c.store, j, log=log, force=True)
    job.on_done = reimport
    return jsonify(job=runner.submit(job))


@app.post("/api/gleapp/open")
def gleapp_open_native():
    _gcase((request.json or {})["g"]).close()
    tools.launch("gleapp", ["-c", request.json["g"], "desktop"])
    return jsonify(ok=True)


# ------------------------------------------------------------------ acquisition: UFADE / ALEX / Velociraptor
@app.post("/api/acquire/gui")
def acquire_gui():
    b = request.json or {}
    if b.get("tool") not in ("ufade", "alex"):
        return err("unknown tool")
    return jsonify(job=runner.submit(acquire.gui_tool_job(case(), b["tool"], b.get("name", ""))))


@app.post("/api/acquire/velociraptor")
def acquire_velociraptor():
    b = request.json or {}
    arts = [a for a in (b.get("artifacts") or "").replace(",", "\n").splitlines()]
    args = (b.get("args") or "").splitlines()
    return jsonify(job=runner.submit(acquire.velociraptor_job(case(), arts, args, b.get("name", ""))))


@app.get("/api/acquire/velociraptor/defaults")
def acquire_velociraptor_defaults():
    return jsonify(artifacts=acquire.VELO_DEFAULT)


# ------------------------------------------------------------------ Crush engine (artifact analysis window)
import subprocess as _sp
from .core import timedecode
from .core.config import IS_WINDOWS, MODULES_DIR
def _target_path(b) -> tuple[Path, str]:
    c = case()
    if b.get("ev"):
        ev = _ev(b["ev"])
        p = fsview.materialize(c, ev, b["node"])
        name = b.get("name") or Path(b["node"]).name
        # bring -wal / -journal companions along so Crush merges them, as it does in its own window
        if not Path(ev["path"]).is_dir() or ev["type"] == "ios_backup":
            for ext in ("-wal", "-shm", "-journal"):
                try:
                    sp = fsview.materialize(c, ev, b["node"] + ext)
                    tgt = p.with_name(p.name + ext)
                    if sp != tgt and not tgt.exists():
                        import shutil
                        shutil.copy2(sp, tgt)
                except Exception:
                    pass
        return p, name
    p = Path(b.get("path", ""))
    if not p.is_file() or not (c.contains(p) or any(_under(p, Path(e["path"])) for e in c.evidence_list())):
        abort(404)
    return p, p.name


@app.post("/api/crush/open")
def crush_open():
    """Open the selected artifact in the external Crush Forensics app (kalink0/crush-forensics)."""
    b = request.json or {}
    if not tools.resolve("crush")["installed"]:
        return err("Crush isn't installed or located yet. Install it (winget install kalink0.Crush) or Locate crush.exe "
                   "on the Tools page, then try again.")
    try:
        p, name = _target_path(b)
    except (RuntimeError, fsview.FsError) as e:
        return err(e)
    tools.launch("crush", [str(p)])
    case().log("CRUSH OPEN", f"{b.get('ev', '')}:{b.get('node') or b.get('path')}")
    return jsonify(ok=True, name=name)


@app.get("/api/crush/status")
def crush_status():
    return jsonify(app=tools.resolve("crush"))


# ------------------------------------------------------------------ timestamps (TimeGlyph)
@app.get("/api/time/identify")
def time_identify():
    v = request.args.get("v", "")
    return jsonify(engine=timedecode.engine(), readings=list(timedecode.identify(v, request.args.get("hint", "")))[:12])


@app.post("/api/time/column")
def time_column():
    b = request.json or {}
    return jsonify(timedecode.infer_column(b.get("values") or [], b.get("hint", ""), context=b.get("context", "")))


@app.post("/api/time/launch")
def time_launch():
    which = (request.json or {}).get("tool", "lens")
    if which == "dcode":
        tools.launch("dcode")
        return jsonify(ok=True)
    info = tools.resolve("timeglyph")
    if not info["installed"]:
        return err("Install TimeGlyph from the Tools page first.")
    lens = Path(info["path"]).with_name("timeglyph-lens" + (".exe" if IS_WINDOWS else ""))
    if not lens.exists():
        return err("timeglyph-lens was not found next to timeglyph (the Windows release includes it).")
    _sp.Popen([str(lens)], cwd=str(lens.parent), creationflags=0x00000008 if IS_WINDOWS else 0)
    return jsonify(ok=True)


# ------------------------------------------------------------------ evidence tagging + bookmarked report
from .core import evreport  # noqa: E402


@app.post("/api/artifacts/tagnote")
def artifacts_tagnote():
    c = case()
    b = request.json or {}
    c.store.tag_note(int(b["tid"]), int(b["rid"]), b["tag"], b.get("note", ""))
    c.log("TAG NOTE EDITED", f"table {b['tid']} row {b['rid']} [{b['tag']}] {b.get('note', '')}")
    return jsonify(ok=True)


@app.post("/api/bookmark")
def bookmark_add():
    """Tag a file, a GLEAPP media item, or a parsed record (Crush / SQL) as evidence, with a note."""
    c = case()
    b = request.json or {}
    kind, tag, note = b.get("kind"), b.get("tag") or "Evidence", b.get("note", "")
    try:
        if kind == "file":
            ev = _ev(b["ev"])
            disp = b.get("display") or b["node"]
            snap = evreport.file_snapshot(c, ev, b["node"], b.get("name") or Path(b["node"]).name, disp)
            ref, title, evid, tool, src = f"{ev['id']}|{b['node']}", snap["name"], ev["id"], evreport.ev_tool(ev), disp
        elif kind == "media":
            gc = next((x for x in gleapp_ws.find_cases(c) if x["path"] == b["g"]), None)
            g = _gcase(b["g"])
            try:
                snap = evreport.gleapp_snapshot(g, int(b["id"]))
            finally:
                g.close()
            ref, title, evid, tool, src = f"{b['g']}|{b['id']}", snap["name"], (gc or {}).get("evidence", ""), \
                f"gleapp:GLEAPP case job #{(gc or {}).get('job', '')}", snap["path"]
        elif kind == "record":
            fp, disp, evid = None, b.get("display") or "", ""
            if b.get("ev"):
                ev = _ev(b["ev"])
                evid = ev["id"]
                fp = fsview.materialize(c, ev, b["node"])
                disp = disp or b["node"]
            elif b.get("path"):
                fp = Path(b["path"])
                if not fp.is_file() or not (c.contains(fp) or any(_under(fp, Path(e["path"])) for e in c.evidence_list())):
                    fp = None
                disp = disp or b["path"]
            snap = evreport.record_snapshot(file_path=fp, file_display=disp, table=b.get("table", ""),
                                            columns=b.get("columns") or [], row=b.get("row") or [],
                                            extra=b.get("extra") or {})
            if b.get("query"):
                snap["query"] = b["query"]
            rowkey = hashlib.sha1(json.dumps([b.get("table"), b.get("row")], default=str).encode()).hexdigest()[:16]
            ref = f"{evid}|{disp}|{rowkey}"
            title = b.get("title") or f"{Path(disp).name} — {b.get('table') or 'record'}"
            tool, src = b.get("tool") or "crush", disp
        else:
            return err("unknown item kind")
    except (fsview.FsError, KeyError, OSError) as e:
        return err(e)
    bid = c.store.bookmark_add(kind=kind, ref=ref, evidence=evid, title=title, tag=tag, note=note,
                               examiner=c.examiner, tool=tool, source=src, data=snap)
    h = snap.get("hashes") or {}
    c.log("ITEM TAGGED", f"[{tag}] {kind} {evid} {src}" + (f" MD5 {h['md5']} SHA1 {h['sha1']}" if h.get("md5") else "")
          + (f" — {note}" if note else ""))
    return jsonify(ok=True, id=bid, hashes=h)


@app.get("/api/bookmarks")
def bookmarks_list():
    return jsonify(items=case().store.bookmarks(request.args.get("kind") or None,
                                                request.args.get("ref") if "ref" in request.args else None))


@app.post("/api/bookmark/update")
def bookmark_update():
    c = case()
    b = request.json or {}
    c.store.bookmark_update(int(b["id"]), b.get("note"), b.get("tag"))
    c.log("TAG NOTE EDITED", f"item {b['id']} {b.get('tag') or ''} {b.get('note') or ''}")
    return jsonify(ok=True)


@app.post("/api/bookmark/remove")
def bookmark_remove():
    c = case()
    b = request.json or {}
    c.store.bookmark_remove(int(b["id"]))
    c.log("ITEM UNTAGGED", f"item {b['id']}")
    return jsonify(ok=True)


@app.get("/api/evidence-items")
def evidence_items():
    c = case()
    tags = [t for t in request.args.get("tags", "").split(",") if t]
    items = evreport.collect(c, tags or None, hash_sources=False, light=True)
    for it in items:
        it["fields"] = dict(list(it["fields"].items())[:12])
    return jsonify(items=items, tags=evreport.DEFAULT_TAGS)


@app.post("/api/evreport")
def evreport_build():
    c = case()
    b = request.json or {}
    p = evreport.build(c, tags=b.get("tags") or None, title=b.get("title", ""), summary=b.get("summary", ""),
                       group_by=b.get("group_by", "tag"), thumbs=b.get("thumbs", True), exhibits=b.get("exhibits", True),
                       include_custody=b.get("custody", True))
    return jsonify(path=str(p), url="/case/" + p.relative_to(c.root).as_posix())


@app.get("/api/evreport/list")
def evreport_list():
    return jsonify(reports=evreport.list_reports(case()))
