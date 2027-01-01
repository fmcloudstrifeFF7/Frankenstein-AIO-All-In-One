"""Importers: pull each tool's native output into the unified artifact store.

Called automatically when a job finishes (and on demand for older jobs). Each importer reads the
tool's own structured output - never its HTML - so nothing is lost or re-interpreted:

  iLEAPP / ALEAPP   _lava_data.lava manifest + _lava_artifacts.db (the LEAPP -> LAVA contract)
  Volatility 3      one JSON-lines file per plugin (tree children flattened)
  Velociraptor      results/<Artifact>.json JSON-lines inside a collection zip/folder
  SpecTacular       JSON/*.json
  Dissect           one JSON-lines file per function
  Sleuth Kit        files.csv / deleted.csv
  GLEAPP            case.gleapp (files table)
  Chainsaw, YARA, keyword search, inventory, Whisper, CLIP
"""
from __future__ import annotations

import csv
import re
import glob
import io
import json
import os
import sqlite3
import zipfile
from pathlib import Path

from .artifacts import ArtifactStore, iso

csv.field_size_limit(16 * 1024 * 1024)


def _ro(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{Path(path).as_posix()}?mode=ro", uri=True, check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con


def _jsonl(path: Path, limit=ArtifactStore.MAX_ROWS):
    with open(path, encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue
            if i >= limit:
                break


def _columns_of(records: list[dict]) -> list:
    cols, seen = [], set()
    for r in records:
        for k in r:
            if k not in seen:
                seen.add(k)
                cols.append(k)
    return cols


def _add_records(store, log, *, job, evidence, tool, category, name, records, source="", drop_private=True,
                 report="", **kw) -> int:
    records = list(records)
    if drop_private:
        records = [{k: v for k, v in r.items() if not str(k).startswith("_") or k in ("_source",)} for r in records]
    if not records:
        return 0
    cols = _columns_of(records[:2000])
    res = store.add_table(job=job, evidence=evidence, tool=tool, category=category, name=name, columns=cols,
                          rows=records, source=source, report=report, **kw)
    log.write(f"  imported {res['rows']:>7} rows  {category + ' / ' if category else ''}{name}\n")
    return res["rows"]


# ---------------------------------------------------------------------------------------------- LEAPP
def import_leapp(store, job, log, tool):
    out = Path(job["outdir"])
    manifests = sorted(out.rglob("_lava_data.lava")) or sorted(out.rglob("_lava_data.json"))
    total = 0
    for man in manifests:
        meta = json.loads(man.read_text("utf-8", "replace"))
        dbp = man.parent / meta.get("lava_db_name", "_lava_artifacts.db")
        if not dbp.exists():
            log.write(f"  [warn] {dbp} missing\n")
            continue
        report_index = next(iter(sorted(man.parent.rglob("index.html"), key=lambda p: len(str(p)))), None)
        con = _ro(dbp)
        media = {}
        try:
            for r in con.execute("SELECT id, extraction_path, source_path FROM _lava_media_items"):
                media[r["id"]] = str((man.parent / r["extraction_path"]).resolve()) if r["extraction_path"] else r["source_path"]
        except sqlite3.Error:
            pass
        mref = {}
        try:
            for r in con.execute("SELECT id, media_item_id FROM _lava_media_references"):
                mref[r["id"]] = media.get(r["media_item_id"])
        except sqlite3.Error:
            pass
        for category, arts in (meta.get("artifacts") or {}).items():
            for a in arts:
                tbl = a.get("tablename")
                cmap = a.get("column_map") or {}
                if not tbl:
                    continue
                try:
                    cur = con.execute(f'SELECT * FROM "{tbl}"')
                except sqlite3.Error as e:
                    log.write(f"  [warn] {category}/{a.get('name')}: {e}\n")
                    continue
                db_cols = [d[0] for d in cur.description]
                names = [str(cmap.get(c, c)) for c in db_cols]
                types = {o["name"]: o["type"] for o in a.get("object_columns") or []}
                epoch_cols = [cmap.get(c, c) for c, t in types.items() if t in ("datetime", "date")]
                media_cols = [cmap.get(c, c) for c, t in types.items() if t == "media"]
                media_idx = [db_cols.index(c) for c, t in types.items() if t == "media" and c in db_cols]

                def gen(cur=cur, media_idx=media_idx):
                    for row in cur:
                        row = list(row)
                        for i in media_idx:
                            v = row[i]
                            if v:
                                row[i] = mref.get(v) or media.get(v) or v
                        yield row
                res = store.add_table(job=job["id"], evidence=job["evidence"], tool=tool, category=category,
                                      name=a.get("name") or tbl, columns=names, rows=gen(),
                                      source=a.get("source_path") or "", report=str(report_index or ""),
                                      time_cols=epoch_cols or None, epoch_cols=epoch_cols, media_cols=media_cols,
                                      base_dir=str(man.parent))
                if res.get("rows"):
                    log.write(f"  imported {res['rows']:>7} rows  {category} / {a.get('name')}\n")
                total += res.get("rows", 0)
        con.close()
    if not manifests:
        log.write("  [warn] no _lava_data.lava manifest found in the output\n")
    return total


# ---------------------------------------------------------------------------------------------- Volatility
def _flatten_vol(rows, depth=0, parent=""):
    for r in rows:
        kids = r.pop("__children", []) or []
        if depth:
            r = {"Depth": depth, **r}
        yield r
        if kids:
            yield from _flatten_vol(kids, depth + 1)


def import_volatility(store, job, log, tool="volatility3"):
    total = 0
    for f in sorted(Path(job["outdir"]).glob("*.jsonl")):
        recs = list(_flatten_vol(list(_jsonl(f))))
        total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool, category="Memory",
                              name=f.stem, records=recs, drop_private=False, group="Memory")
    return total


# ---------------------------------------------------------------------------------------------- Dissect
def import_dissect(store, job, log, tool="dissect"):
    total = 0
    for f in sorted(Path(job["outdir"]).glob("*.jsonl")):
        if f.name == "target-info.jsonl":
            recs = list(_jsonl(f))
            total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool,
                                  category="System", name="System information", records=recs, timeline=False)
            continue
        recs = list(_jsonl(f))
        total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool, category="Dissect",
                              name=f.stem, records=recs)
    return total


# ---------------------------------------------------------------------------------------------- Velociraptor
def _velo_results(root):
    """Yield (artifact_name, iterator of dict rows) from a collection zip or folder."""
    p = Path(root)
    if p.is_file() and zipfile.is_zipfile(p):
        z = zipfile.ZipFile(p)
        names = z.namelist()
        if "data.zip" in names and not any(n.startswith("results/") for n in names):
            raise RuntimeError("This collection is password protected (data.zip inside). Extract it with the "
                               "password first, then add the extracted folder or data.zip as evidence.")
        for n in names:
            if n.startswith("results/") and n.endswith(".json"):
                name = n[len("results/"):-5].replace("%2F", "/")

                def gen(n=n):
                    with z.open(n) as fh:
                        for line in io.TextIOWrapper(fh, encoding="utf-8", errors="replace"):
                            line = line.strip()
                            if line:
                                try:
                                    yield json.loads(line)
                                except json.JSONDecodeError:
                                    pass
                yield name, gen()
    else:
        for f in sorted((p / "results").rglob("*.json")):
            name = str(f.relative_to(p / "results"))[:-5].replace("%2F", "/").replace(os.sep, "/")
            yield name, _jsonl(f)


def import_velociraptor(store, job, log, tool="velociraptor", path=None):
    total = 0
    src = path or (job.get("options") or {}).get("collection")
    if not src:
        zips = sorted(Path(job["outdir"]).glob("*.zip"))
        src = str(zips[0]) if zips else None
    if not src:
        log.write("  [warn] no Velociraptor collection found\n")
        return 0
    for name, rows in _velo_results(src):
        cat = name.split(".")[0] if "." in name else "Velociraptor"
        recs = []
        for r in rows:
            if isinstance(r, dict):
                recs.append(r)
            if len(recs) >= ArtifactStore.MAX_ROWS:
                break
        total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool, category=cat,
                              name=name, records=recs, drop_private=False, source=str(src))
    return total


# ---------------------------------------------------------------------------------------------- SpecTacular
SPEC_NAMES = {"identifiers": "Identifiers", "media_hits": "Media hits", "metaai_prompts": "Meta AI prompts",
              "stella_linked_accounts": "Linked accounts"}


def import_spectacular(store, job, log, tool="spectacular"):
    total = 0
    report = next(iter(sorted(Path(job["outdir"]).rglob("report.html"))), "")
    for f in sorted(Path(job["outdir"]).rglob("JSON/*.json")):
        if f.stem == "summary":
            continue
        try:
            data = json.loads(f.read_text("utf-8", "replace"))
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            data = [data]
        recs = [r for r in data if isinstance(r, dict)]
        total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool, category="Smart Glasses",
                              name=SPEC_NAMES.get(f.stem, f.stem.replace("_", " ").title()), records=recs,
                              report=str(report), group="Smart Glasses")
    return total


# ---------------------------------------------------------------------------------------------- GLEAPP
GLEAPP_COLS = ["rel_path", "kind", "ext", "size", "created_dt", "mtime", "camera", "gps_lat", "gps_lon", "width",
               "height", "duration", "md5", "sha1", "sha256", "phash", "hashset_hit", "category", "reviewed",
               "stack_id", "faces", "origin", "orig_path", "notes"]


def import_gleapp(store, job, log, tool="gleapp"):
    dbs = sorted(Path(job["outdir"]).rglob("case.gleapp"))
    total = 0
    for dbp in dbs:
        con = _ro(dbp)
        have = {r[1] for r in con.execute("PRAGMA table_info(files)")}
        cols = [c for c in GLEAPP_COLS if c in have]
        cats = {r["code"]: r["name"] for r in con.execute("SELECT code, name FROM categories")} if \
            con.execute("SELECT 1 FROM sqlite_master WHERE name='categories'").fetchone() else {}
        names = {"rel_path": "Path", "kind": "Kind", "ext": "Extension", "size": "Size", "created_dt": "Captured",
                 "mtime": "Modified", "camera": "Camera", "gps_lat": "Latitude", "gps_lon": "Longitude",
                 "width": "Width", "height": "Height", "duration": "Duration (s)", "md5": "MD5", "sha1": "SHA1",
                 "sha256": "SHA256", "phash": "pHash", "hashset_hit": "Hash set hit", "category": "Category",
                 "reviewed": "Reviewed", "stack_id": "Duplicate group", "faces": "Faces", "origin": "Origin",
                 "orig_path": "Original path", "notes": "Notes"}

        def gen():
            for r in con.execute(f"SELECT {', '.join(cols)} FROM files WHERE kind IN ('image','video')"):
                d = dict(r)
                if "category" in d:
                    d["category"] = cats.get(d["category"], d["category"])
                if d.get("mtime"):
                    d["mtime"] = iso(d["mtime"])
                yield [d.get(c) for c in cols]
        res = store.add_table(job=job["id"], evidence=job["evidence"], tool=tool, category="GLEAPP",
                              name="Media catalogue (GLEAPP)", columns=[names[c] for c in cols], rows=gen(),
                              time_cols=["Captured"] if "created_dt" in cols else None, group="Media",
                              source=str(dbp), base_dir=str(dbp.parent))
        log.write(f"  imported {res['rows']:>7} rows  GLEAPP media catalogue\n")
        total += res["rows"]
        con.close()
    return total


# ---------------------------------------------------------------------------------------------- simple ones
def _csv_records(path, limit=ArtifactStore.MAX_ROWS):
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as f:
        for i, r in enumerate(csv.DictReader(f)):
            yield r
            if i >= limit:
                break


def import_tsk(store, job, log, tool="sleuthkit"):
    out, total = Path(job["outdir"]), 0
    for fn, name, tl in (("deleted.csv", "Deleted files (Sleuth Kit)", True), ("files.csv", "All files (Sleuth Kit)", False)):
        if (out / fn).exists():
            total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool, category="File System",
                                  name=name, records=_csv_records(out / fn), drop_private=False, group="File System",
                                  timeline=tl, time_cols=["modified_utc", "created_utc"] if tl else [])
    return total


def import_chainsaw(store, job, log, tool="chainsaw"):
    total = 0
    for f in sorted(Path(job["outdir"]).rglob("*.csv")):
        total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool, category="Sigma",
                              name=f"Sigma detections: {f.stem}", records=_csv_records(f), drop_private=False,
                              group="Detections & Alerts")
    return total


def import_simple_jsonl(store, job, log, tool, fname, category, name, group, timeline=True, time_cols=None):
    p = Path(job["outdir"]) / fname
    if not p.exists():
        return 0
    return _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool, category=category, name=name,
                        records=_jsonl(p), drop_private=False, group=group, timeline=timeline, time_cols=time_cols)


def import_search(store, job, log, tool="search"):
    terms = []
    try:
        terms = json.loads((Path(job["outdir"]) / "terms.json").read_text("utf-8"))
    except Exception:
        pass
    return import_simple_jsonl(store, job, log, tool, "hits.jsonl", "Keyword search",
                               f"Keyword hits: {', '.join(terms)[:60]}", "Keyword Search", timeline=False)


def import_inventory(store, job, log, tool="inventory"):
    return import_simple_jsonl(store, job, log, tool, "inventory.jsonl", "File System", "File inventory",
                               "File System", timeline=False)


def import_whisper(store, job, log, tool="whisper"):
    p = Path(job["outdir"]) / "transcripts.jsonl"
    if not p.exists():
        return 0
    recs = [{"File": r["file"], "Language": r.get("language"), "Duration (s)": r.get("duration"),
             "Transcript": r.get("text")} for r in _jsonl(p)]
    return _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool, category="Whisper",
                        name="Audio transcripts", records=recs, group="Audio Transcripts", timeline=False)


def import_clip(store, job, log, tool="clip"):
    p = Path(job["outdir"]) / "items.jsonl"
    if not p.exists():
        return 0
    recs = [{"File": r["file"], "Kind": r.get("kind"), "Frame (s)": r.get("t"),
             "AI-generated score": r.get("ai_score"),
             "Top tag": (r.get("tags") or [[None]])[0][0], "Width": r.get("w"), "Height": r.get("h")}
            for r in _jsonl(p)]
    return _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool, category="AI",
                        name="AI image index (CLIP / UnivFD)", records=recs, group="Media", timeline=False)


def import_bitlocker(store, job, log, tool="bitlocker"):
    return import_simple_jsonl(store, job, log, tool, "keys.jsonl", "BitLocker", "BitLocker recovery material",
                               "Accounts & Identity", timeline=False)


def import_media(store, job, log, tool="media"):
    """OCR text and speech transcripts of the refined media set -> Refined Results + keyword search."""
    root = Path(job["outdir"]).parent                      # <case>/media_analysis
    n = 0
    with store.lock:                                       # each media run re-imports the whole set: drop the old copy
        for r in store.db.execute("SELECT id, tbl, view FROM tables WHERE job!=? AND (tool IN ('exif','ocr','docs') OR "
                                  "(tool='whisper' AND name='Speech-to-text (media set)'))", (job["id"],)).fetchall():
            store._drop_table(r)
    cat_db = root.parent / "catalog.db"
    if cat_db.exists():
        con = sqlite3.connect(cat_db)
        try:
            rows = con.execute("SELECT ev, path, taken, time_src, make, model, software, lat, lon, w, h, deleted, carved "
                               "FROM media_exif").fetchall()
        except sqlite3.Error:
            rows = []
        con.close()
        recs = [{"Evidence": r[0], "File": r[1], "Taken": r[2], "Time source": r[3], "Make": r[4], "Model": r[5],
                 "Software": r[6], "Latitude": r[7], "Longitude": r[8], "Width": r[9], "Height": r[10],
                 "Deleted": "yes" if r[11] else "", "Carved": "yes" if r[12] else ""} for r in rows]
        n += _add_records(store, log, job=job["id"], evidence="", tool="exif", category="Media",
                          name="Photo EXIF", records=recs, group="Media", time_cols=["Taken"])
    p = root / "ocr" / "ocr.jsonl"
    if p.exists():
        recs = []
        for r in _jsonl(p):
            for pg in r.get("pages") or [{"page": 1, "method": "OCR", "text": r.get("text")}]:
                recs.append({"Evidence": r.get("ev"), "File": r.get("display") or r.get("path"),
                             "Page": pg.get("page"), "Method": pg.get("method"),
                             "Deleted": "yes" if r.get("deleted") else "",
                             "Carved": "yes" if r.get("carved") else "", "Text": pg.get("text")})
        n += _add_records(store, log, job=job["id"], evidence="", tool="ocr", category="OCR",
                          name="Text in pictures (OCR)", records=recs, group="Media", timeline=False)
    p = root / "ocr" / "docs_pdf.jsonl"
    if p.exists():
        recs = []
        for r in _jsonl(p):
            for pg in r.get("pages") or [{"page": 1, "method": "OCR", "text": r.get("text")}]:
                recs.append({"Evidence": r.get("ev"), "File": r.get("display") or r.get("path"), "Type": "PDF",
                             "Page": pg.get("page"), "Method": pg.get("method"),
                             "Deleted": "yes" if r.get("deleted") else "",
                             "Carved": "yes" if r.get("carved") else "", "Text": pg.get("text")})
        n += _add_records(store, log, job=job["id"], evidence="", tool="docs", category="Documents",
                          name="Text in recovered PDFs", records=recs, group="Documents", timeline=False)
    p = root / "ocr" / "docs.jsonl"
    if p.exists():
        recs = [{"Evidence": r.get("ev"), "File": r.get("display") or r.get("path"),
                 "Type": (r.get("ext") or "").upper(), "Deleted": "yes" if r.get("deleted") else "",
                 "Carved": "yes" if r.get("carved") else "", "Characters": r.get("chars"),
                 "Text": r.get("text")} for r in _jsonl(p)]
        n += _add_records(store, log, job=job["id"], evidence="", tool="docs", category="Documents",
                          name="Text in recovered documents (Word/Excel/CSV/text)", records=recs,
                          group="Documents", timeline=False)
    p = root / "speech" / "transcripts.jsonl"
    if p.exists():
        recs = [{"File": r["file"], "Language": r.get("language"), "Duration (s)": r.get("duration"),
                 "Transcript": r.get("text")} for r in _jsonl(p)]
        n += _add_records(store, log, job=job["id"], evidence="", tool="whisper", category="Whisper",
                          name="Speech-to-text (media set)", records=recs, group="Audio Transcripts", timeline=False)
    return n


def import_vestigex(case, store, dbp: Path, job, log) -> int:
    """Read every table of a VESTIGEX case database (vestigex.db) into Refined Results, so its results sit
    next to DFIR-AIO's own and are searchable / taggable. VESTIGEX's schema isn't published, so tables are
    imported as they are (internal bookkeeping tables skipped); timestamps are recognised by column name."""
    import sqlite3 as _sq
    con = _sq.connect(f"file:{Path(dbp).as_posix()}?mode=ro", uri=True)
    skip = re.compile(r"^(sqlite_|_|alembic|migrations?|schema|settings|config|users?|sessions?|audit|jobs?|fts|.*_fts.*|"
                      r".*_(data|idx|docsize|content|config)$)", re.I)
    n = 0
    tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    log.write(f"{len(tables)} tables in {dbp}\n")
    for t in tables:
        if skip.match(t):
            continue
        try:
            cur = con.execute(f'SELECT * FROM "{t}" LIMIT {ArtifactStore.MAX_ROWS}')
        except _sq.Error as e:
            log.write(f"  [skip] {t}: {e}\n")
            continue
        cols = [d[0] for d in cur.description]
        rows = [[v.hex() if isinstance(v, bytes) and len(v) > 64 else v for v in r] for r in cur]
        if not rows:
            continue
        tcols = [c for c in cols if re.search(r"(time|date|_at$|^ts$|created|modified|accessed)", c, re.I)]
        res = store.add_table(job=job.id, evidence="", tool="vestigex", category="VESTIGEX",
                              name=t.replace("_", " ").strip().capitalize(), columns=cols, rows=rows,
                              source=str(dbp), time_cols=tcols or None)
        log.write(f"  imported {res.get('rows', 0):>7} rows  {t}\n")
        n += res.get("rows", 0)
    con.close()
    store.mark_imported(job.id, 0, n)
    log.write(f"VESTIGEX import finished: {n} rows.\n")
    return n


def import_winartifacts(store, job, log, tool="winartifacts"):
    """USB devices + installed programs parsed from the registry hives of a disk image / triage folder."""
    out = Path(job["outdir"])
    total = 0
    total += import_simple_jsonl(store, job, log, tool, "usb.jsonl", "USB devices",
                                 "USB devices (registry)", "Connected Devices & Network", timeline=False)
    total += import_simple_jsonl(store, job, log, tool, "programs.jsonl", "Installed Programs",
                                 "Installed programs (registry)", "Operating System", timeline=False)
    if not (out / "usb.jsonl").exists() and not (out / "programs.jsonl").exists():
        log.write("  [warn] no usb.jsonl / programs.jsonl produced\n")
    return total


def import_useractivity(store, job, log, tool="useractivity"):
    """Event-log activity: logons/logoffs, power on/off, and the broad activity timeline."""
    total = 0
    total += import_simple_jsonl(store, job, log, tool, "logon.jsonl", "User Activity",
                                 "Logons & Logoffs", "User Activity", timeline=True, time_cols=["Time"])
    total += import_simple_jsonl(store, job, log, tool, "power.jsonl", "User Activity",
                                 "Power On / Off", "User Activity", timeline=True, time_cols=["Time"])
    total += import_simple_jsonl(store, job, log, tool, "activity.jsonl", "User Activity",
                                 "Event log activity", "User Activity", timeline=True, time_cols=["Time"])
    return total


def import_encryption(store, job, log, tool="encryption"):
    return import_simple_jsonl(store, job, log, tool, "encrypted.jsonl", "Encryption",
                               "Encrypted volumes & files", "Detections & Alerts", timeline=False)


def import_metaai(store, job, log, tool="metaai"):
    """Load IWMSAN's meta_ai_artifacts.json into the case artifact store so the
    Meta AI / Ray-Ban glasses findings also appear in Mobile Artifacts and on the
    Dashboard. (The IWMSAN HTML report is surfaced separately as a Tool report.)"""
    out = Path(job["outdir"])
    aj = out / "meta_ai_artifacts.json"
    if not aj.exists():
        hits = list(out.rglob("meta_ai_artifacts.json"))
        aj = hits[0] if hits else aj
    if aj.exists():
        try:
            data = json.loads(aj.read_text("utf-8"))
        except Exception as e:
            log.write(f"  [metaai] could not read {aj.name}: {e}\n")
            return 0
        total = 0
        rfp = data.get("recovered_from_phone") or {}
        if rfp:
            total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool,
                                  category="Meta AI", name="Identified device (Meta AI host phone)",
                                  records=[rfp], group="Smart Glasses", timeline=False)
        ids = data.get("identifiers") or []
        if ids:
            total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool,
                                  category="Meta AI", name="Meta glasses & Meta AI identifiers",
                                  records=ids, group="Smart Glasses", timeline=False)
        for name, rows in (data.get("tables") or {}).items():
            if not rows:
                continue
            chat = name.startswith("Meta AI chat")
            grp = ("Chats & Messages" if chat
                   else "Location & Travel" if "location" in name.lower()
                   else "Smart Glasses")
            tcols = [c for c in ("Cache file modified",) if c in rows[0]] or \
                [c for c in rows[0] if c.endswith("(UTC)")][:1]
            total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool,
                                  category="Meta AI", name=name, records=rows, group=grp,
                                  time_cols=tcols, timeline=bool(tcols) and chat)
        # glasses media manifest (original locations + MD5/SHA1) so media corroborates across tools
        try:
            import csv as _csv
            for hc in sorted(out.rglob("hashes.csv")):
                if hc.parent.name.lower() != "glasses_media":
                    continue
                recs = list(_csv.DictReader(hc.open(encoding="utf-8", errors="replace")))
                if recs:
                    total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool,
                                          category="Meta AI", name="Glasses media \u2014 locations & hashes",
                                          records=recs, group="Smart Glasses", timeline=False)
                break
        except Exception as e:  # noqa: BLE001
            log.write(f"  [metaai] glasses hashes.csv: {e}\n")
        return total
    # legacy fallback: the old built-in parser's manifest.json layout
    man = out / "manifest.json"
    if not man.exists():
        return 0
    total = 0
    for t in json.loads(man.read_text("utf-8")).get("tables", []):
        recs = list(_jsonl(out / "tables" / t["file"]))
        if not recs:
            continue
        chat = t["name"].startswith("Meta AI chat")
        tcols = [c for c in ("Log line time", "Cache file modified") if c in recs[0]] or \
            [c for c in recs[0] if c.endswith("(UTC)")][:1]
        total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool, category="Meta AI",
                              name=t["name"], records=recs, group="Chats & Messages" if chat else "Smart Glasses",
                              time_cols=tcols, timeline=bool(tcols) and chat)
    return total


def import_keychain(store, job, log, tool="dyfyk"):
    total = 0
    total += import_simple_jsonl(store, job, log, tool, "cellebrite_keychain.jsonl", "Keychain",
                                 "Cellebrite decrypted keychain", "Accounts & Identity", timeline=False)
    total += import_simple_jsonl(store, job, log, tool, "graykey_keychain.jsonl", "Keychain",
                                 "GrayKey keychain", "Accounts & Identity", timeline=False)
    total += import_simple_jsonl(store, job, log, tool, "graykey_passwords.jsonl", "Keychain",
                                 "GrayKey passwords list", "Accounts & Identity", timeline=False)
    return total


def import_hindsight(store, job, log):
    """Hindsight JSONL -> one table per artifact type (source_long), grouped by browser+user."""
    out = Path(job["outdir"])
    total = 0
    for f in sorted(out.glob("hindsight_*.jsonl")):
        who = f.stem[len("hindsight_"):]
        buckets = {}
        for rec in _jsonl(f):
            nm = rec.get("source_long") or rec.get("data_type") or "Hindsight record"
            buckets.setdefault(nm, []).append(rec)
        for nm, recs in buckets.items():
            total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool="hindsight",
                                  category="Web & Browser", name=f"{nm} ({who})", records=recs)
    return total


def import_macapt(store, job, log):
    """mac_apt SQLite output (mac_apt.db / APFS_Volumes_*.db) -> one artifact table per DB table."""
    import sqlite3 as _sq
    out = Path(job["outdir"])
    skip = {"version_info", "version", "sqlite_sequence", "exportedfileinfo", "exported_files_log"}
    total = 0
    for db in sorted(out.glob("mac_apt.db")) + sorted(out.glob("APFS_Volumes_*.db")):
        try:
            con = _sq.connect(f"file:{db}?mode=ro", uri=True)
        except Exception:  # noqa: BLE001
            continue
        con.row_factory = _sq.Row
        try:
            tabs = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        except Exception:  # noqa: BLE001
            con.close(); continue
        for t in tabs:
            if t.lower() in skip:
                continue
            try:
                rows = [dict(r) for r in con.execute(f'SELECT * FROM "{t}" LIMIT 200000')]
            except Exception:  # noqa: BLE001
                continue
            if not rows:
                continue
            total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool="macapt",
                                  category="macOS (mac_apt)", name=t, records=rows)
        con.close()
    return total


def import_regripper(store, job, log, tool="regripper"):
    """RegRipper rip.exe output -> one 'Windows Registry' table per hive (one row per plugin),
    credited to RegRipper so it sits beside the other tools' registry findings for cross-validation.
    The full per-plugin output is kept in the Detail column and report.html is linked."""
    out = Path(job["outdir"])
    f = out / "regripper.jsonl"
    if not f.exists():
        log.write("  [warn] no regripper.jsonl produced\n")
        return 0
    report = str(out / "report.html") if (out / "report.html").exists() else ""
    buckets = {}
    for rec in _jsonl(f):
        nm = rec.get("hive") or "Registry"
        if rec.get("user"):
            nm = f"{nm} ({rec['user']})"
        buckets.setdefault(nm, []).append(rec)
    total = 0
    for nm, recs in sorted(buckets.items()):
        total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool,
                              category="Windows Registry", name=nm, records=recs, report=report,
                              timeline=False)
    return total


def import_iped(store, job, log, tool="iped"):
    """IPED FileList.csv -> per-category 'Files (IPED)' tables. The MD5/SHA1 columns feed the
    cross-tool corroboration index, and each category folds into the matching domain group so IPED's
    items sit beside the other tools' findings for side-by-side comparison."""
    import csv as _csv
    out = Path(job["outdir"])
    src = None
    for p in (out / "FileList.csv", out / "case" / "FileList.csv"):
        if p.exists():
            src = p
            break
    if src is None:
        g = list(out.glob("*/FileList.csv")) or list(out.glob("*/case/FileList.csv")) or list(out.rglob("FileList.csv"))
        src = g[0] if g else None
    if src is None:
        log.write("  [warn] no IPED FileList.csv found - enable 'File List CSV' in the IPED profile\n")
        return 0
    _csv.field_size_limit(2**31 - 1)
    keep = ["Name", "Path", "Size", "Extension", "Category", "MD5", "SHA1",
            "Deleted", "Carved", "Accessed", "Modified", "Created"]
    buckets = {}
    with open(src, encoding="utf-8-sig", newline="") as f:
        for row in _csv.DictReader(f):
            cat = (row.get("Category") or "Other files").split("|")[0].strip() or "Other files"
            buckets.setdefault(cat, []).append({k: row.get(k, "") for k in keep})
    total = 0
    for cat, rows in sorted(buckets.items(), key=lambda kv: -len(kv[1])):
        total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool,
                              category="Files (IPED)", name=cat, records=rows,
                              time_cols=["Modified", "Created", "Accessed"], drop_private=False)
    return total


def import_axiom(store, job, log, tool="axiom"):
    """Magnet AXIOM portable case (Case.mfdb) -> per-artifact 'AXIOM' tables + a media-hash table.
    Reads the mfdb read-only; parsed values and MD5/SHA1 feed the cross-tool corroboration index."""
    import sqlite3 as _sq
    from collections import defaultdict
    out = Path(job["outdir"])
    mfdb = None
    for p in (out / "Case.mfdb", out / "Case Files" / "Case.mfdb"):
        if p.exists():
            mfdb = p
            break
    if mfdb is None:
        g = list(out.glob("*/Case.mfdb")) or list(out.glob("*/*/Case.mfdb")) or list(out.rglob("Case.mfdb"))
        mfdb = g[0] if g else None
    if mfdb is None:
        log.write("  [warn] no Case.mfdb found under the AXIOM case folder\n")
        return 0
    con = None
    for _uri in (f"file:{mfdb}?mode=ro", f"file:{mfdb}?immutable=1"):
        _c = None
        try:
            _c = _sq.connect(_uri, uri=True, timeout=30)
            _c.execute("SELECT 1 FROM artifact_version LIMIT 1")
            con = _c
            break
        except Exception:  # noqa: BLE001
            if _c is not None:
                try:
                    _c.close()
                except Exception:  # noqa: BLE001
                    pass
    if con is None:
        log.write(f"  [axiom] cannot open {mfdb.name} - close AXIOM Examine if it has the case open\n")
        return 0
    con.row_factory = _sq.Row
    try:
        art = {r["artifact_version_id"]: r["artifact_name"]
               for r in con.execute("SELECT artifact_version_id, artifact_name FROM artifact_version")}
        fdef = {r["fragment_definition_id"]: (r["name"] or "field")
                for r in con.execute("SELECT fragment_definition_id, name FROM fragment_definition")}
        hit_art = {r["hit_id"]: art.get(r["artifact_version_id"], "Unknown")
                   for r in con.execute("SELECT hit_id, artifact_version_id FROM scan_artifact_hit")}
        buckets = defaultdict(dict)
        for r in con.execute("SELECT hit_id, fragment_definition_id, value FROM hit_fragment "
                             "WHERE value IS NOT NULL AND value != ''"):
            a = hit_art.get(r["hit_id"], "Unknown")
            row = buckets[a].setdefault(r["hit_id"], {})
            f = fdef.get(r["fragment_definition_id"], "field")
            row[f] = (str(row[f]) + " | " + str(r["value"])) if f in row else r["value"]
    except Exception as e:  # noqa: BLE001
        log.write(f"  [axiom] read error: {e}\n")
        con.close()
        return 0
    total = 0
    for a, hits in sorted(buckets.items(), key=lambda kv: -len(kv[1])):
        rows = list(hits.values())
        if rows:
            total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool,
                                  category="AXIOM", name=str(a)[:60], records=rows, drop_private=False)
    try:
        hrows = [{"MD5": r["md5"], "SHA1": r["sha1"]}
                 for r in con.execute("SELECT md5, sha1 FROM hit_media_category WHERE md5 IS NOT NULL AND md5!=''")]
        if hrows:
            total += _add_records(store, log, job=job["id"], evidence=job["evidence"], tool=tool,
                                  category="AXIOM", name="Media hashes", records=hrows, drop_private=False)
    except Exception:  # noqa: BLE001
        pass
    con.close()
    return total


IMPORTERS = {
    "metaai": import_metaai,
    # keychain intentionally NOT imported into the artifact store (Dashboard/Mobile
    # Artifacts) — the decrypted keychain is reviewed in its own "Keychain Decrypted
    # DYFYK" tab instead. Re-add '"keychain": import_keychain,' to restore it.
    "winartifacts": import_winartifacts,
    "useractivity": import_useractivity,
    "encryption": import_encryption,
    "media": import_media,
    "yara": lambda s, j, l: import_simple_jsonl(s, j, l, "yara", "yara_hits.jsonl", "YARA", "YARA rule matches",
                                                "Detections & Alerts", timeline=False),
    "bitlocker": import_bitlocker,
    "ileapp": lambda s, j, l: import_leapp(s, j, l, "ileapp"),
    "aleapp": lambda s, j, l: import_leapp(s, j, l, "aleapp"),
    "igor": lambda s, j, l: import_leapp(s, j, l, "igor"),
    "rleapp": lambda s, j, l: import_leapp(s, j, l, "rleapp"),
    "dleapp": lambda s, j, l: import_leapp(s, j, l, "dleapp"),
    "volatility": import_volatility,
    "dissect": import_dissect,
    "velociraptor": import_velociraptor,
    "spectacular": import_spectacular,
    "gleapp": import_gleapp,
    "tsk": import_tsk,
    "sigma": import_chainsaw,
    "yara": lambda s, j, l: import_simple_jsonl(s, j, l, "yara", "yara_hits.jsonl", "YARA", "YARA rule matches",
                                                "Detections & Alerts", timeline=False),
    "search": import_search,
    "inventory": import_inventory,
    "whisper": import_whisper,
    "clip": import_clip,
    "hindsight": import_hindsight,
    "macapt": import_macapt,
    "regripper": import_regripper,
    "iped": import_iped,
    "axiom": import_axiom,
}


def import_job(case, store: ArtifactStore, job: dict, log=None, force=False) -> int:
    """Import one finished job. Returns the number of rows imported."""
    imp = IMPORTERS.get(job["module"])
    if not imp or job.get("status") != "done":
        return 0
    if store.is_imported(job["id"]) and not force:
        return 0
    if force:
        store.forget_job(job["id"])
    own = log is None
    log = log or open(Path(job["outdir"]) / "import.log", "a", encoding="utf-8")
    log.write(f"\n--- importing into the case artifact database ---\n")
    try:
        n = imp(store, job, log) or 0
        store.mark_imported(job["id"], 0, n)
        log.write(f"--- {n} rows imported ---\n")
        return n
    except Exception as e:
        import traceback
        store.mark_imported(job["id"], 0, 0, str(e))
        log.write(f"[import error] {e}\n{traceback.format_exc()}\n")
        return 0
    finally:
        if own:
            log.close()


def import_pending(case, store: ArtifactStore) -> int:
    n = 0
    for j in reversed(case.jobs(5000)):
        if j["status"] == "done" and j["module"] in IMPORTERS and not store.is_imported(j["id"]):
            n += import_job(case, store, j)
    return n
