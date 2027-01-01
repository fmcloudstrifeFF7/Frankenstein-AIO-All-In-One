"""Tagged evidence: snapshots of non-table items, and the bookmarked-evidence HTML report.

Everything an examiner tags in DFIR-AIO ends up here:

  * artifact rows (Artifacts view / timeline / search)   -> store.tags
  * files in the file tree (any evidence, incl. images)  -> store.bookmarks kind="file"
  * GLEAPP media items                                   -> store.bookmarks kind="media"
  * records from Crush parsing / recovery / SQL queries  -> store.bookmarks kind="record"

The report is one self-contained HTML file (thumbnails embedded) in <case>/exports/evidence_report_<stamp>/,
optionally with verified copies of tagged files in exhibits/. Each item lists the evidence it came from, the
path(s) inside that evidence, the tool and parser that produced it, its fields and embedded metadata, and
MD5/SHA-1 (+SHA-256) values where the underlying file is available. The report's own SHA-256 is written next
to it and to the chain-of-custody log.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import html
import io
import json
import os
import re
import shutil
from pathlib import Path

from .config import APP_NAME, APP_VERSION
from . import fsview, mediameta

TOOL_INFO = {
    "ileapp": ("iLEAPP", "iOS Logs, Events, And Plists Parser (A. Brignoni)"),
    "aleapp": ("ALEAPP", "Android Logs, Events, And Protobuf Parser (A. Brignoni)"),
    "rleapp": ("RLEAPP", "Returns Logs, Events, And Protobuf Parser (A. Brignoni)"),
    "dleapp": ("DLEAPP", "Desktop Logs, Events, And Protobuf Parser (A. Brignoni)"),
    "volatility3": ("Volatility 3", "Volatility Foundation memory analysis framework"),
    "velociraptor": ("Velociraptor", "Velociraptor (Rapid7) collection results"),
    "spectacular": ("SpecTacular", "SpecTacular smart-glasses artifact parser"),
    "gleapp": ("GLEAPP", "GLEAPP media triage (A. Brignoni)"),
    "metaai": ("DFIR-AIO Meta AI parser", "DFIR-AIO built-in Meta AI app / Ray-Ban Meta parser (after F. Mazzola & K. Rogers research)"),
    "dissect": ("Dissect", "Fox-IT Dissect target-query"),
    "sleuthkit": ("The Sleuth Kit", "The Sleuth Kit (fls / icat / tsk_gettimes)"),
    "chainsaw": ("Chainsaw", "WithSecure Chainsaw event-log hunting"),
    "yara": ("YARA", "YARA rule matching"),
    "search": ("Keyword search", "DFIR-AIO built-in keyword search"),
    "inventory": ("File inventory", "DFIR-AIO built-in file inventory / hashing"),
    "whisper": ("Whisper", "OpenAI Whisper large-v3-turbo transcription (faster-whisper)"),
    "clip": ("CLIP ViT-L/14", "OpenCLIP image-text search"),
    "bitlocker": ("BitLocker key search", "DFIR-AIO built-in BitLocker recovery-key search"),
    "fs": ("DFIR-AIO file system", "DFIR-AIO file tree"),
    "crush": ("Crush Forensics", "Crush Forensics parsing engine (kalink0)"),
    "sql": ("SQL workbench", "DFIR-AIO read-only SQL workbench (SQLite)"),
}
PATHY = re.compile(r"(source|path|file|location|origin|full ?name)", re.I)
HASH_LIMIT = 4 << 30            # don't hash files larger than 4 GiB while building a report
DEFAULT_TAGS = ["Evidence", "Bookmark", "Follow up", "Exculpatory", "Not relevant"]


def tool_label(t: str) -> str:
    base = (t or "").split(":")[0]
    lab = TOOL_INFO.get(base, (t, ""))[0]
    if ":" in (t or ""):
        lab += " — " + t.split(":", 1)[1]
    return lab


def _e(s) -> str:
    return html.escape("" if s is None else str(s))


def human(n) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        return ""
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


# ------------------------------------------------------------------------------------------- snapshots
def ev_tool(ev: dict) -> str:
    if ev.get("kind") == "image":
        return "fs:The Sleuth Kit fls/icat"
    if ev.get("type") == "ios_backup":
        return "fs:iOS backup Manifest.db"
    if ev.get("kind") in ("zip", "ufdr", "tar", "gz", "7z"):
        return f"fs:{ev.get('kind')} archive reader"
    return "fs:folder"


def hashes_of(p: Path) -> dict:
    try:
        if p.is_file() and p.stat().st_size <= HASH_LIMIT:
            return fsview.file_hashes(p)
    except OSError:
        pass
    return {}


def file_snapshot(case, ev: dict, node: str, name: str, display: str = "") -> dict:
    p = fsview.materialize(case, ev, node)
    st = p.stat()
    meta = {}
    try:
        d = fsview.describe(p, name)
        meta["File type"] = d.get("kind") or ""
        meta["MIME"] = d.get("mime") or ""
        if d.get("tables"):
            meta["SQLite tables"] = ", ".join(d["tables"][:60])
    except Exception:
        pass
    media = {}
    try:
        mm = mediameta.metadata(p, name)
        media = mm.get("media") or {}
        if mm.get("gps"):
            media["GPS (decimal)"] = f"{mm['gps']['lat']:.6f}, {mm['gps']['lon']:.6f}"
    except Exception:
        pass
    h = hashes_of(p)
    return {"name": name, "node": node, "path": display or node, "size": st.st_size, "hashes": h,
            "fields": {k: v for k, v in meta.items() if v}, "metadata": media, "local": str(p),
            "summary": f"{display or node} · {human(st.st_size)}" + (f" · MD5 {h['md5']}" if h else "")}


def gleapp_snapshot(gcase, fid: int) -> dict:
    d = gcase.detail(fid)
    raw = d.get("raw") or {}
    p = Path(raw.get("path") or "")
    fields = {}
    for k, lab in (("rel_path", "Relative path"), ("source", "GLEAPP source"), ("kind", "Kind"), ("ext", "Extension"),
                   ("width", "Width"), ("height", "Height"), ("duration", "Duration (s)"), ("created_dt", "Capture time (EXIF)"),
                   ("camera", "Camera"), ("faces", "Faces detected"), ("phash", "pHash"), ("triage", "Triage"),
                   ("notes", "GLEAPP notes")):
        if raw.get(k) not in (None, ""):
            fields[lab] = raw[k]
    for k, lab in (("mtime", "Modified (file system)"), ("ctime", "Created (file system)"), ("atime", "Accessed (file system)")):
        if raw.get(k):
            try:
                fields[lab] = dt.datetime.fromtimestamp(float(raw[k]), dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            except (TypeError, ValueError, OSError):
                pass
    if raw.get("gps_lat") is not None and raw.get("gps_lon") is not None:
        fields["GPS"] = f"{raw['gps_lat']:.6f}, {raw['gps_lon']:.6f}"
    if raw.get("category") is not None:
        cats = {c["code"]: c["name"] for c in gcase.categories()}
        fields["Project VIC category"] = f"{raw['category']} — {cats.get(raw['category'], '')}".rstrip(" —")
    if d.get("flags"):
        fl = {f.get("code"): f.get("name") for f in gcase.flags()}
        fields["GLEAPP flags"] = ", ".join(str(fl.get(f, f)) for f in d["flags"])
    if raw.get("hashset_hit"):
        fields["Hash-set hit"] = f"{raw.get('hashset_hit')} {raw.get('hashset_kind') or ''} {raw.get('hashset_cat') or ''}".strip()
    h = {k: raw[k] for k in ("md5", "sha1", "sha256") if raw.get(k)}
    if not h and p.is_file():
        h = hashes_of(p)
    media = {}
    if p.is_file():
        try:
            mm = mediameta.metadata(p, p.name)
            media = mm.get("media") or {}
        except Exception:
            pass
    thumb = str(Path(gcase.root) / "thumbs" / raw["thumb"]) if raw.get("thumb") else ""
    return {"name": d.get("name") or p.name, "path": raw.get("orig_path") or raw.get("rel_path") or str(p),
            "size": raw.get("size"), "hashes": h, "fields": fields, "metadata": media,
            "local": str(p) if p.is_file() else "", "thumb": thumb,
            "summary": f"{raw.get('rel_path') or p.name}" + (f" · MD5 {h['md5']}" if h.get("md5") else "")}


def record_snapshot(*, file_path: Path | None, file_display: str, table: str, columns: list, row: list,
                    extra: dict | None = None) -> dict:
    vals = {}
    for c, v in zip(columns, row):
        if isinstance(v, dict) and "__bytes__" in v:
            v = f"<{v['__bytes__']} bytes> {str(v.get('hex', ''))[:96]}"
        elif isinstance(v, (dict, list)):
            v = json.dumps(v, ensure_ascii=False)[:4000]
        vals[str(c)] = v
    h = hashes_of(file_path) if file_path else {}
    summ = " · ".join(f"{k}: {v}" for k, v in vals.items() if v not in (None, ""))[:300]
    return {"path": file_display, "table": table, "fields": vals, "hashes": h, "metadata": extra or {},
            "summary": summ}


# ------------------------------------------------------------------------------------------- collect
def _resolve_in_evidence(case, ev: dict | None, path: str, cache: dict) -> tuple[Path | None, dict]:
    """Find the bytes of a source path a tool reported, to hash it. Returns (local path, hashes)."""
    if not path or not ev:
        return None, {}
    key = (ev["id"], path)
    if key in cache:
        return cache[key]
    res = (None, {})
    p = Path(path)
    try:
        if p.is_absolute() and p.is_file():
            res = (p, hashes_of(p))
        elif ev.get("kind") != "image":
            cand = [path.replace("\\", "/").lstrip("/")]
            low = cand[0].lower()
            for marker in ("private/var/", "var/mobile/", "data/data/", "data/media/", "data/user/", "data/system",
                           "users/", "windows/", "library/", "mobile/"):
                i = low.find(marker)
                if i > 0:
                    cand.append(cand[0][i:])
            for c in cand:
                try:
                    lp = fsview.materialize(case, ev, c)
                    res = (lp, hashes_of(lp))
                    break
                except Exception:
                    continue
    except OSError:
        pass
    cache[key] = res
    return res


def collect(case, tags: list[str] | None = None, hash_sources=True, light=False) -> list[dict]:
    store = case.store
    _media = (lambda p, col, thumb=None: {"column": col, "path": str(p), "name": p.name}) if light else _media_entry
    evs = {e["id"]: e for e in case.evidence_list()}
    cache: dict = {}
    items = []
    with store.lock:
        trows = store.db.execute("SELECT t.tid, t.rid, t.tag, t.note, t.ts, t.examiner FROM tags t ORDER BY t.ts").fetchall()
    for tid, rid, tag, note, ts, examiner in trows:
        if tags and tag not in tags:
            continue
        r = store.row(tid, rid)
        if not r:
            continue
        m = r["meta"]
        ev = evs.get(m["evidence"])
        vals = {k: v for k, v in r["values"].items() if v not in (None, "")}
        sources = []
        if m.get("source"):
            sources.append({"label": "Artifact source", "path": m["source"]})
        for k, v in vals.items():
            sv = str(v)
            if PATHY.search(k) and ("/" in sv or "\\" in sv) and len(sv) < 1000 and k not in (m.get("media_cols") or []):
                sources.append({"label": k, "path": sv})
        media = []
        for col in m.get("media_cols") or []:
            v = r["values"].get(col)
            if v and Path(str(v)).is_file():
                media.append(_media(Path(str(v)), col))
        src_hash = {}
        if hash_sources:
            for s in sources:
                lp, h = _resolve_in_evidence(case, ev, s["path"], cache)
                if h:
                    s["hashes"] = h
                    src_hash = src_hash or h
        reported = {}
        for k, v in vals.items():
            kl = re.sub(r"[^a-z0-9]", "", k.lower())
            for h, n in (("md5", 32), ("sha1", 40), ("sha256", 64)):
                if kl in (h, h + "hash", "hash" + h) and re.fullmatch(r"[0-9a-fA-F]{%d}" % n, str(v).strip()):
                    reported[h] = str(v).strip().lower()
        job = case.job(m["job"]) if m.get("job") else None
        items.append({
            "kind": "artifact", "key": f"a{tid}_{rid}", "tag": tag, "note": note, "ts": ts, "examiner": examiner,
            "title": m["name"], "category": m.get("category") or "", "group": m.get("grp") or "",
            "tool": m["tool"], "tool_label": tool_label(m["tool"]), "evidence": m["evidence"],
            "evidence_name": (ev or {}).get("name", ""), "job": m.get("job"),
            "job_title": (job or {}).get("title", ""), "job_ended": (job or {}).get("ended", ""),
            "report": m.get("report") or "", "sources": sources, "fields": vals,
            "time_cols": m.get("time_cols") or [], "metadata": {}, "hashes": src_hash, "reported_hashes": reported, "media": media,
            "ref": {"tid": tid, "rid": rid}})
    for b in store.bookmarks(full=True):
        if tags and b["tag"] not in tags:
            continue
        d = b["data"]
        ev = evs.get(b["evidence"])
        sources = [{"label": "Path in evidence", "path": d.get("path") or b.get("source") or "",
                    **({"hashes": d["hashes"]} if d.get("hashes") else {})}]
        if b["kind"] == "record" and d.get("table"):
            sources.append({"label": "Table / structure", "path": d["table"]})
        if d.get("query"):
            sources.append({"label": "SQL query", "path": d["query"]})
        media = []
        lp = Path(d["local"]) if d.get("local") else None
        if b["kind"] in ("file", "media") and lp and lp.is_file() and \
                lp.suffix.lower() in mediameta.IMAGE_EXT | mediameta.VIDEO_EXT | {".gif", ".png", ".bmp", ".webp"}:
            media.append(_media(lp, "file", thumb=d.get("thumb")))
        elif d.get("thumb") and Path(d["thumb"]).is_file():
            media.append({"column": "thumbnail", "path": d["thumb"], "name": Path(d["thumb"]).name,
                          "thumb": "" if light else _thumb(Path(d["thumb"]))})
        items.append({
            "kind": b["kind"], "key": f"b{b['id']}", "tag": b["tag"], "note": b["note"], "ts": b["ts"],
            "examiner": b["examiner"], "title": b["title"],
            "category": {"file": "Files", "media": "Media (GLEAPP)", "record": "Parsed records"}.get(b["kind"], b["kind"]),
            "group": {"file": "Files", "media": "Media", "record": "Parsed records"}.get(b["kind"], ""),
            "tool": b["tool"], "tool_label": tool_label(b["tool"]), "evidence": b["evidence"],
            "evidence_name": (ev or {}).get("name", ""), "job": None, "job_title": "", "job_ended": "",
            "report": "", "sources": sources, "fields": d.get("fields") or {}, "time_cols": [],
            "metadata": d.get("metadata") or {}, "hashes": d.get("hashes") or {}, "media": media,
            "size": d.get("size"), "local": d.get("local") or "", "ref": {"bid": b["id"]}})
    return items


def _thumb(p: Path, size=420) -> str:
    try:
        from PIL import Image
        try:
            import pillow_heif  # noqa: F401
            pillow_heif.register_heif_opener()
        except Exception:
            pass
        with Image.open(p) as im:
            im.thumbnail((size, size))
            if im.mode not in ("RGB", "L"):
                im = im.convert("RGB")
            buf = io.BytesIO()
            im.save(buf, "JPEG", quality=78)
        return "data:image/jpeg;base64," + base64.b64encode(buf.getvalue()).decode()
    except Exception:
        return ""


def _media_entry(p: Path, col: str, thumb: str | None = None) -> dict:
    e = {"column": col, "path": str(p), "name": p.name, "hashes": hashes_of(p)}
    try:
        e["size"] = p.stat().st_size
        mm = mediameta.metadata(p, p.name)
        e["metadata"] = mm.get("media") or {}
    except Exception:
        e["metadata"] = {}
    e["thumb"] = _thumb(p) or (_thumb(Path(thumb)) if thumb and Path(thumb).is_file() else "")
    return e


# ------------------------------------------------------------------------------------------- report
CSS = """
:root{--ink:#14201a;--dim:#5c6b63;--line:#d5ded8;--acc:#1f7a4d;--soft:#eef4f0;--warn:#9a5b00;--bad:#b3261e}
*{box-sizing:border-box}body{font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:var(--ink);margin:0;background:#fff}
.wrap{max-width:1100px;margin:0 auto;padding:36px 32px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;border-bottom:2px solid var(--acc);padding-bottom:5px;margin:38px 0 14px}
h3{font-size:15px;margin:0}.dim{color:var(--dim)}.s{font-size:12px}.mono,.h{font-family:Consolas,"Cascadia Mono",monospace}
.h{font-size:12px;word-break:break-all}table{border-collapse:collapse;width:100%}
td,th{border:1px solid var(--line);padding:5px 8px;vertical-align:top;text-align:left}th{background:var(--soft);font-weight:600}
dl{display:grid;grid-template-columns:190px 1fr;gap:3px 14px;margin:0}dt{color:var(--dim)}dd{margin:0;word-break:break-word}
.cover{border:1px solid var(--line);border-left:6px solid var(--acc);padding:20px 24px;border-radius:6px}
.banner{font:600 11px/1 Consolas,monospace;letter-spacing:.12em;color:var(--acc);margin-bottom:10px}
.toc a{color:var(--ink);text-decoration:none}.toc a:hover{text-decoration:underline}
.toc td{border:none;border-bottom:1px solid var(--line);padding:4px 6px}
.item{border:1px solid var(--line);border-radius:6px;margin:0 0 18px;page-break-inside:avoid;break-inside:avoid}
.ih{display:flex;gap:10px;align-items:center;background:var(--soft);padding:9px 14px;border-bottom:1px solid var(--line);border-radius:6px 6px 0 0}
.ib{padding:12px 14px}.num{font:700 13px Consolas,monospace;color:var(--acc)}
.pill{display:inline-block;font-size:11px;font-weight:600;padding:2px 8px;border-radius:10px;border:1px solid var(--line);background:#fff;white-space:nowrap}
.tag-Evidence{background:#1f7a4d;color:#fff;border-color:#1f7a4d}.tag-Exculpatory{background:#24589c;color:#fff;border-color:#24589c}
.tag-Follow{background:#fff4e0;color:var(--warn);border-color:#f0d29a}
.note{background:#fffbe8;border:1px solid #efe1a6;border-radius:4px;padding:8px 12px;margin:0 0 10px;white-space:pre-wrap}
.sec{font:600 11px/1 Consolas,monospace;letter-spacing:.08em;color:var(--dim);margin:12px 0 5px;text-transform:uppercase}
.kv td:first-child{width:220px;color:var(--dim);background:#fafcfb}.kv td{font-size:13px;word-break:break-word}
.media{display:flex;gap:14px;flex-wrap:wrap;margin-top:6px}.media figure{margin:0;max-width:440px}
.media img{max-width:100%;max-height:340px;border:1px solid var(--line);border-radius:4px;display:block}
.media figcaption{font-size:12px;color:var(--dim);margin-top:4px;word-break:break-all}
.sum td{text-align:right}.sum td:first-child{text-align:left}.ok{color:var(--acc);font-weight:600}.bad{color:var(--bad);font-weight:600}
.foot{margin-top:40px;font-size:12px;color:var(--dim);border-top:1px solid var(--line);padding-top:10px}
@media print{.wrap{padding:0}a{color:inherit}h2{page-break-after:avoid}.noprint{display:none}}
"""


def _kv(d: dict, time_cols=(), limit=4000) -> str:
    rows = []
    for k, v in d.items():
        if v in (None, ""):
            continue
        sv = str(v)
        if len(sv) > limit:
            sv = sv[:limit] + " …"
        rows.append(f"<tr><td>{_e(k)}{' <span class=s>(UTC)</span>' if k in time_cols else ''}</td><td>{_e(sv)}</td></tr>")
    return f"<table class=kv>{''.join(rows)}</table>" if rows else ""


def _hash_rows(h: dict) -> str:
    return "".join(f"<tr><td>{k.upper().replace('SHA', 'SHA-')}</td><td class=h>{_e(h[k])}</td></tr>"
                   for k in ("md5", "sha1", "sha256") if h.get(k))


def build(case, *, tags: list[str] | None = None, title: str = "", summary: str = "", group_by: str = "tag",
          thumbs: bool = True, exhibits: bool = True, include_custody: bool = True, examiner: str = "") -> Path:
    info = case.info()
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir = case.root / "exports" / f"evidence_report_{stamp}"
    outdir.mkdir(parents=True, exist_ok=True)
    items = collect(case, tags)
    tag_order = {t: i for i, t in enumerate(DEFAULT_TAGS)}
    if group_by == "category":
        keyf = lambda it: (it["group"] or it["category"] or "Other")
    elif group_by == "evidence":
        keyf = lambda it: f"{it['evidence']} — {it['evidence_name']}"
    else:
        keyf = lambda it: it["tag"]
    items.sort(key=lambda it: (tag_order.get(it["tag"], 99) if group_by == "tag" else 0, keyf(it), it["ts"] or ""))
    groups: dict[str, list] = {}
    for it in items:
        groups.setdefault(keyf(it), []).append(it)

    # exhibits: verified copies of the tagged files / media
    exdir = outdir / "exhibits"
    n = 0
    for gi, (g, its) in enumerate(groups.items()):
        for it in its:
            n += 1
            it["no"] = n
            if not exhibits:
                continue
            files = []
            if it.get("local") and Path(it["local"]).is_file():
                files.append(("file", Path(it["local"]), it["hashes"]))
            for me in it["media"]:
                if Path(me["path"]).is_file() and me["column"] != "thumbnail" and not any(f[1] == Path(me["path"]) for f in files):
                    files.append((me["column"], Path(me["path"]), me.get("hashes") or {}))
            it["exhibits"] = []
            for col, src, h in files:
                try:
                    if src.stat().st_size > HASH_LIMIT:
                        continue
                    exdir.mkdir(exist_ok=True)
                    dest = exdir / f"{n:03d}_{re.sub(r'[^A-Za-z0-9._-]+', '_', src.name)[:90]}"
                    shutil.copy2(src, dest)
                    hh = fsview.file_hashes(dest)
                    it["exhibits"].append({"rel": f"exhibits/{dest.name}", "name": src.name, "hashes": hh,
                                           "verified": (not h.get("md5")) or h.get("md5") == hh["md5"]})
                except OSError:
                    continue

    ex = examiner or info.get("examiner") or case.examiner
    now = dt.datetime.now().astimezone()
    evs = case.evidence_list()
    used_ev = {it["evidence"] for it in items}
    tag_counts: dict[str, int] = {}
    for it in items:
        tag_counts[it["tag"]] = tag_counts.get(it["tag"], 0) + 1
    tools_used: dict[str, dict] = {}
    for it in items:
        base = (it["tool"] or "").split(":")[0]
        t = tools_used.setdefault(base, {"label": TOOL_INFO.get(base, (base, ""))[0], "desc": TOOL_INFO.get(base, ("", base))[1],
                                         "n": 0, "detail": set()})
        t["n"] += 1
        if ":" in (it["tool"] or ""):
            t["detail"].add(it["tool"].split(":", 1)[1])
        if it.get("job_title"):
            t["detail"].add(f"job #{it['job']} {it['job_title']}")

    P = []
    P.append(f"""<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>{_e(title or 'Evidence report')} — {_e(info.get('number'))}</title><style>{CSS}</style></head><body><div class=wrap>
<div class=cover><div class=banner>{_e(APP_NAME.upper())} // REPORT OF TAGGED ITEMS OF EVIDENTIARY VALUE</div>
<h1>{_e(title or 'Forensic examination — tagged evidence')}</h1>
<dl style="margin-top:12px"><dt>Case number</dt><dd>{_e(info.get('number'))}</dd><dt>Case name</dt><dd>{_e(info.get('name'))}</dd>
<dt>Agency</dt><dd>{_e(info.get('agency'))}</dd><dt>Examiner</dt><dd>{_e(ex)}</dd>
<dt>Report generated</dt><dd>{_e(now.isoformat(timespec='seconds'))}</dd><dt>Software</dt><dd>{_e(APP_NAME)} {_e(APP_VERSION)}</dd>
<dt>Items reported</dt><dd>{len(items)} ({_e(', '.join(f'{k}: {v}' for k, v in tag_counts.items()) or 'none')})</dd>
<dt>Tags included</dt><dd>{_e(', '.join(tags) if tags else 'all')}</dd></dl></div>""")
    if info.get("description") or summary:
        P.append("<h2>Summary</h2>")
        if info.get("description"):
            P.append(f"<p><b>Case description.</b> {_e(info.get('description'))}</p>")
        if summary:
            P.append("".join(f"<p>{_e(par)}</p>" for par in summary.split("\n\n")))
    # evidence
    P.append("<h2>Evidence items</h2><table><tr><th>ID</th><th>Name / location</th><th>Type</th><th>Size</th><th>Acquisition hashes</th><th>Items</th></tr>")
    for e in evs:
        if used_ev and e["id"] not in used_ev and e.get("parent") is None and len(evs) > 12:
            continue
        cnt = sum(1 for it in items if it["evidence"] == e["id"])
        hs = "<br>".join(f"{k.upper()} {_e(e[k])}" for k in ("md5", "sha1", "sha256") if e.get(k)) or f"<span class=dim>{_e(e.get('hash_status'))}</span>"
        P.append(f"<tr><td class=mono>{_e(e['id'])}</td><td>{_e(e['name'])}<div class='s dim h'>{_e(e['path'])}</div></td>"
                 f"<td>{_e(e['details'].get('label') or e['type'])}</td><td style='white-space:nowrap'>{human(e['size'])}</td>"
                 f"<td class=h>{hs}</td><td style='text-align:right'>{cnt or ''}</td></tr>")
    P.append("</table>")
    # contents
    P.append("<h2>Contents</h2><table class=toc>")
    for g, its in groups.items():
        P.append(f"<tr><td colspan=4 style='padding-top:10px'><b>{_e(g)}</b> <span class=dim>({len(its)})</span></td></tr>")
        for it in its:
            P.append(f"<tr><td class=num style='width:60px'><a href='#i{it['no']}'>{it['no']:03d}</a></td><td><a href='#i{it['no']}'>{_e(it['title'])}</a></td>"
                     f"<td class='s dim'>{_e(it['tool_label'])}</td><td class='s dim'>{_e(it['evidence'])}</td></tr>")
    P.append("</table>")
    # items
    for g, its in groups.items():
        P.append(f"<h2>{_e(g)} <span class=dim style='font-weight:400'>({len(its)})</span></h2>")
        for it in its:
            tagcls = "tag-" + it["tag"].split()[0]
            P.append(f"<div class=item id='i{it['no']}'><div class=ih><span class=num>#{it['no']:03d}</span><h3 style='flex:1'>{_e(it['title'])}</h3>"
                     f"<span class='pill {tagcls}'>{_e(it['tag'])}</span></div><div class=ib>")
            if it.get("note"):
                P.append(f"<div class=note><b>Examiner note:</b> {_e(it['note'])}</div>")
            prov = {"Evidence": f"{it['evidence']} — {it['evidence_name']}", "Parsed by": it["tool_label"],
                    "Category": " / ".join(x for x in (it["group"], it["category"]) if x and x != it["title"]),
                    "Tool job": f"#{it['job']} {it['job_title']} (finished {it['job_ended']})" if it.get("job") else "",
                    "Tagged": f"{it['ts']} by {it['examiner']}",
                    "Tool report": it.get("report") or ""}
            P.append("<div class=sec>Provenance</div>" + _kv(prov))
            if it["sources"]:
                rows = []
                for s in it["sources"]:
                    if not s.get("path"):
                        continue
                    rows.append(f"<tr><td>{_e(s['label'])}</td><td class=h>{_e(s['path'])}"
                                + (f"<table style='margin-top:4px'>{_hash_rows(s['hashes'])}</table>" if s.get("hashes") else "")
                                + "</td></tr>")
                if rows:
                    P.append("<div class=sec>Source path(s)</div><table class=kv>" + "".join(rows) + "</table>")
            if it["fields"]:
                P.append(f"<div class=sec>{'Record' if it['kind'] in ('artifact', 'record') else 'File properties'}</div>"
                         + _kv(it["fields"], set(it["time_cols"])))
            if it.get("size") is not None and it["kind"] in ("file", "media"):
                P.append(_kv({"Size": f"{human(it['size'])} ({it['size']:,} bytes)" if isinstance(it["size"], int) else it["size"]}))
            if it["metadata"]:
                P.append("<div class=sec>Embedded metadata</div>" + _kv(it["metadata"]))
            if it["hashes"] and it["kind"] in ("file", "media", "record"):
                P.append("<div class=sec>Hash values</div><table class=kv>" + _hash_rows(it["hashes"]) + "</table>")
            elif it.get("reported_hashes"):
                P.append("<div class=sec>Hash values (as reported by the tool)</div><table class=kv>" + _hash_rows(it["reported_hashes"]) + "</table>")
            elif it["kind"] == "artifact" and not any(s.get("hashes") for s in it["sources"]) and not it["media"]:
                P.append("<div class='s dim' style='margin-top:6px'>Hash values: the source file was not available as a "
                         "discrete file to hash (e.g. it resides inside a disk image or was parsed in place by the tool).</div>")
            if it["media"]:
                P.append("<div class=sec>Media</div><div class=media>")
                for me in it["media"]:
                    img = f"<img src='{me['thumb']}' alt=''>" if thumbs and me.get("thumb") else ""
                    hh = me.get("hashes") or {}
                    cap = f"{_e(me['name'])}" + (f"<br>MD5 {_e(hh['md5'])}<br>SHA-1 {_e(hh['sha1'])}" if hh.get("md5") else "")
                    P.append(f"<figure>{img}<figcaption>{cap}</figcaption></figure>")
                P.append("</div>")
                for me in it["media"]:
                    if me.get("metadata") and it["kind"] == "artifact":
                        P.append(f"<div class=sec>Metadata — {_e(me['name'])}</div>" + _kv(me["metadata"]))
            if it.get("exhibits"):
                P.append("<div class=sec>Exhibit copies</div><table class=kv>" + "".join(
                    f"<tr><td><a href='{_e(x['rel'])}'>{_e(x['rel'])}</a></td><td class=h>MD5 {_e(x['hashes']['md5'])}<br>"
                    f"SHA-1 {_e(x['hashes']['sha1'])}{'' if x['verified'] else ' <span class=bad>(differs from source hash)</span>'}</td></tr>"
                    for x in it["exhibits"]) + "</table>")
            P.append("</div></div>")
    if not items:
        P.append("<p class=dim>No tagged items match the selected tags.</p>")
    # tools / method
    P.append("<h2>Tools and methodology</h2><table><tr><th>Tool</th><th>Description</th><th>Used for</th><th>Items</th></tr>")
    for t in tools_used.values():
        P.append(f"<tr><td>{_e(t['label'])}</td><td class=s>{_e(t['desc'])}</td><td class='s dim'>{'<br>'.join(_e(x) for x in sorted(t['detail'])[:12])}</td>"
                 f"<td style='text-align:right'>{t['n']}</td></tr>")
    P.append("</table><p class='s dim'>Evidence was processed with " + _e(APP_NAME) + " " + _e(APP_VERSION) +
             ", which runs each tool against the registered evidence (read-only) and imports its results into a case "
             "artifact database. Databases are copied before querying. Times are shown as reported by the parsing tool; "
             "columns marked (UTC) were normalized to UTC. File hashes are calculated when the report is generated "
             "from the file as it exists in the evidence or tool output; exhibit copies are re-hashed after copying.</p>")
    if include_custody:
        ok, bad = case.verify_custody()
        rel = [c for c in reversed(case.custody(5000)) if any(w in c["action"] for w in ("EVIDENCE", "TAG", "BOOKMARK", "EXPORT", "HASH"))]
        P.append(f"<h2>Chain of custody (relevant entries)</h2><p>Custody log integrity: "
                 + ("<span class=ok>INTACT</span>" if ok else f"<span class=bad>BROKEN at entry {bad}</span>")
                 + "</p><table><tr><th>Time</th><th>Examiner</th><th>Action</th><th>Detail</th></tr>"
                 + "".join(f"<tr><td class=s style='white-space:nowrap'>{_e(c['ts'])}</td><td class=s>{_e(c['examiner'])}</td>"
                           f"<td class=s>{_e(c['action'])}</td><td class='s h'>{_e(c['detail'])}</td></tr>" for c in rel[-400:])
                 + "</table>")
    P.append(f"<div class=foot>Generated by {_e(APP_NAME)} {_e(APP_VERSION)} on {_e(now.isoformat(timespec='seconds'))}. "
             f"The SHA-256 of this file is recorded in report.html.sha256 and in the case chain-of-custody log.</div></div></body></html>")
    out = outdir / "report.html"
    out.write_text("".join(P), "utf-8")
    h = hashlib.sha256(out.read_bytes()).hexdigest()
    (outdir / "report.html.sha256").write_text(f"{h}  report.html\n", "utf-8")
    case.log("EVIDENCE REPORT", f"{out} items={len(items)} SHA256 {h}")
    return out


def list_reports(case) -> list[dict]:
    out = []
    for d in sorted((case.root / "exports").glob("evidence_report_*"), reverse=True):
        f = d / "report.html"
        if f.is_file():
            sha = (d / "report.html.sha256").read_text("utf-8").split()[0] if (d / "report.html.sha256").is_file() else ""
            out.append({"name": d.name, "path": str(f), "url": "/case/" + f.relative_to(case.root).as_posix(),
                        "created": dt.datetime.fromtimestamp(f.stat().st_mtime).isoformat(timespec="seconds"),
                        "size": f.stat().st_size, "sha256": sha,
                        "exhibits": len(list((d / "exhibits").glob("*"))) if (d / "exhibits").is_dir() else 0})
    return out
