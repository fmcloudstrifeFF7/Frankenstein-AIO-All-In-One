"""The refined media set: every picture and video DFIR-AIO's file catalog found (all evidence, including
deleted and carved files), gathered once into <case>/media_analysis/media/<evidence>/<original path>.

GLEAPP ingests that folder, so its full review GUI - every filter, category, flag, duplicate group,
similar-image search, hash set, report - works on DFIR-AIO's results. Photo scan, OCR and speech-to-text
read the same folder. A manifest (catalog.db, table media_set) maps every copy back to its evidence item,
original path, deleted/carved state and hashes, so tagged items keep their provenance.
"""
from __future__ import annotations

import os
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
from pathlib import Path

from . import catalog, fsview, tools
from .config import IS_WINDOWS, journal_mode_for

NOWIN = 0x08000000 if IS_WINDOWS else 0
BAD = '<>:"|?*'


def root(case) -> Path:
    return case.root / "media_analysis"


def media_dir(case) -> Path:
    return root(case) / "media"


def gleapp_case(case) -> Path:
    return root(case) / "gleapp_case"


def _safe(part: str) -> str:
    s = "".join("_" if (c in BAD or ord(c) < 32) else c for c in part).rstrip(". ")
    return s[:120] or "_"


MANIFEST = """CREATE TABLE IF NOT EXISTS media_set (rel TEXT PRIMARY KEY, file_id INTEGER, ev TEXT, node TEXT,
    path TEXT, deleted INTEGER, carved INTEGER, category TEXT, type TEXT, size INTEGER, md5 TEXT, sha1 TEXT, ts TEXT)"""

MEDIA_EXTS = {
    "Pictures": {".jpg", ".jpeg", ".png", ".heic", ".heif", ".gif", ".bmp", ".tiff", ".tif", ".webp", ".dng", ".jp2"},
    "Videos": {".mov", ".mp4", ".m4v", ".avi", ".3gp", ".3g2", ".mkv", ".webm", ".hevc", ".wmv", ".flv", ".mpg", ".mpeg"},
    "Audio": {".wav", ".mp3", ".m4a", ".aac", ".amr", ".caf", ".flac", ".ogg", ".opus", ".aif", ".aiff"},
}


def _cat_for(ext: str):
    ext = (ext or "").lower()
    for cat, exts in MEDIA_EXTS.items():
        if ext in exts:
            return cat
    return None


def discover_extracted_media(case) -> list:
    """Find already-extracted 'media' folders inside iLEAPP/ALEAPP/DLEAPP/RLEAPP report outputs under this case.
    These hold the forensically-relevant media the parsers pulled out as ordinary files - no image extraction
    needed, so scanning them is near-instant compared with rebuilding the set from the forensic image."""
    out, seen = [], set()
    base = case.root / "output"
    if not base.exists():
        return out
    cands = []
    for tool_dir in base.glob("*/*"):  # output/<evidence>/<tool_run>
        if not tool_dir.is_dir():
            continue
        if not any(tool_dir.name.lower().startswith(t) for t in ("ileapp", "aleapp", "dleapp", "rleapp")):
            continue
        cands += list(tool_dir.glob("*/media")) + list(tool_dir.glob("media"))
    for cand in cands:
        rp = str(cand.resolve())
        if rp in seen or not cand.is_dir():
            continue
        seen.add(rp)
        try:
            n = sum(1 for f in cand.iterdir() if f.is_file() and _cat_for(f.suffix))
        except OSError:
            n = 0
        if n:
            run = cand.parent.parent.name  # the ileapp_<ts> run folder
            out.append({"path": str(cand), "label": run, "count": n})
    out.sort(key=lambda x: x["path"], reverse=True)
    return out


def _lava_source_map(folder: Path) -> dict:
    """iLEAPP/ALEAPP (LAVA) record every extracted media file's ORIGINAL device path in _lava_artifacts.db
    (table _lava_media_items: id = the media file's name stem, source_path = where it was recovered from).
    Return {name_stem: (source_path, mime)} so the media set keeps the real forensic path, not the report path."""
    out = {}
    for db in (folder.parent / "_lava_artifacts.db", folder.parent.parent / "_lava_artifacts.db"):
        if not db.exists():
            continue
        try:
            c = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=30)
            if c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='_lava_media_items'").fetchone():
                for mid, sp, mime in c.execute("SELECT id, source_path, type FROM _lava_media_items"):
                    if mid:
                        out[str(mid)] = (sp or "", mime or "")
            c.close()
        except sqlite3.Error:
            pass
        if out:
            break
    return out


def build_from_folders(case, log, folders, cats=("Pictures", "Videos"), exclude_system=True) -> dict:
    """Index an existing folder of already-extracted media (e.g. an iLEAPP/ALEAPP report 'media' folder)
    straight into the media set - hard-link where possible, no per-file image extraction. Fast.

    Each file's original recovery path is taken from the parser's LAVA database (_lava_media_items) so the
    manifest carries where the media really came from on the device, not the report's media-folder path.
    System/OS media (by that real path) is skipped by default so the set stays evidential."""
    md = media_dir(case)
    md.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(catalog.db_path(case), timeout=120)
    con.execute("PRAGMA busy_timeout=120000")
    con.execute(f"PRAGMA journal_mode={journal_mode_for(catalog.db_path(case))}")
    con.execute(MANIFEST)
    have = {r[0]: r[1] for r in con.execute("SELECT rel, size FROM media_set")}
    want = set(cats)
    excl = [e.lower() for e in getattr(catalog, "MEDIA_EXCLUDE", [])] if exclude_system else []
    n_new = n_skip = n_fail = n_sys = n_nomap = seen = 0
    t0 = time.time()
    for folder in folders:
        b = Path(folder)
        if not b.is_dir():
            log.write(f"[folder] not found: {folder}\n")
            continue
        label = _safe(b.parent.parent.name if b.name.lower() == "media" else b.name) or "extracted"
        smap = _lava_source_map(b)
        log.write(f"[folder media] {label}: {len(smap)} source-path records from the parser's LAVA database\n")
        for src in b.rglob("*"):
            if not src.is_file():
                continue
            cat = _cat_for(src.suffix)
            if not cat or cat not in want:
                continue
            seen += 1
            sp, _mime = smap.get(src.stem, ("", ""))
            if not sp:
                n_nomap += 1
            orig = sp or src.name  # real recovery path when known
            if excl and sp and any(k in ("/" + sp.lower().replace("\\", "/")) for k in excl):
                n_sys += 1
                continue
            rel = "/".join([label] + [_safe(p) for p in orig.replace("\\", "/").split("/") if p])
            dest = md / rel
            if len(str(dest)) > 240:
                rel = f"{label}/_long/{_safe(src.name)[-80:]}"
                dest = md / rel
            try:
                sz = src.stat().st_size
            except OSError:
                sz = None
            if rel in have and dest.exists() and (have[rel] or 0) == (sz or 0):
                n_skip += 1
                continue
            try:
                dest.parent.mkdir(parents=True, exist_ok=True)
                if dest.exists():
                    dest.unlink()
                try:
                    os.link(src, dest)
                except OSError:
                    shutil.copy2(src, dest)
                con.execute("INSERT OR REPLACE INTO media_set VALUES(?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'))",
                            (rel, None, label, src.name, orig, 0, 0, cat,
                             src.suffix.lower().lstrip("."), sz, None, None))
                n_new += 1
            except Exception as e:  # noqa: BLE001
                n_fail += 1
                log.write(f"[folder] {src}: {e}\n")
            if (n_new + n_fail) % 200 == 0:
                con.commit()
                log.write(f"[folder media] {n_new} added, {n_skip} already there, {n_fail} failed\n")
                log.flush()
    con.commit()
    con.close()
    log.write(f"[folder media] {n_new} added, {n_skip} already there, {n_fail} failed, "
              f"{n_sys} system media skipped, {n_nomap} without a source-path record - "
              f"{seen} media files seen in {time.time() - t0:.0f}s\n")
    return {"added": n_new, "skipped": n_skip, "failed": n_fail, "system_skipped": n_sys,
            "no_source_path": n_nomap, "total": seen}


def build(case, log, cats=("Pictures", "Videos"), evs=None) -> dict:
    """Copy (hard-link where possible) the catalog's media into the media set. Incremental."""
    md = media_dir(case)
    md.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(catalog.db_path(case), timeout=120)
    con.execute("PRAGMA busy_timeout=120000")
    con.execute(f"PRAGMA journal_mode={journal_mode_for(catalog.db_path(case))}")
    con.execute(MANIFEST)
    have = {r[0]: r[1] for r in con.execute("SELECT rel, size FROM media_set")}
    rows = catalog.media_rows(case, cats, evs)
    evcache = {}
    n_new = n_skip = n_fail = 0
    t0 = time.time()
    for r in rows:
        ev = evcache.get(r["ev"]) or evcache.setdefault(r["ev"], case.evidence(r["ev"]))
        if not ev:
            continue
        parts = [_safe(p) for p in r["path"].replace("\\", "/").split("/") if p]
        if r["deleted"]:
            parts = ["_deleted"] + parts
        rel = "/".join([r["ev"]] + parts)
        dest = md / rel
        if len(str(dest)) > 240:
            rel = f"{r['ev']}/_long_paths/{r['id']}_{parts[-1][-80:]}"
            dest = md / rel
        if rel in have and dest.exists() and (have[rel] or 0) == (r["size"] or 0):
            n_skip += 1
            continue
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            p = Path(ev["path"])
            if p.is_dir() and ev["type"] != "ios_backup" and ev.get("kind") != "image":
                src = p / r["node"]
            else:
                src = fsview.materialize(case, ev, r["node"])
            if dest.exists():
                dest.unlink()
            try:
                os.link(src, dest)
            except OSError:
                shutil.copy2(src, dest)
            con.execute("INSERT OR REPLACE INTO media_set VALUES(?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'))",
                        (rel, r["id"], r["ev"], r["node"], r["path"], r["deleted"], r["carved"], r["category"],
                         r["type"], r["size"], r["md5"], r["sha1"]))
            n_new += 1
        except Exception as e:  # noqa: BLE001
            n_fail += 1
            log.write(f"[warn] {r['ev']}:{r['path']}: {e}\n")
        if (n_new + n_fail) % 200 == 0:
            con.commit()
            log.write(f"[media set] {n_new} added, {n_skip} already there, {n_fail} failed\n")
            log.flush()
    con.commit()
    con.close()
    msg = f"[media set] {n_new} added, {n_skip} already there, {n_fail} failed - {len(rows)} media files in {time.time() - t0:.0f}s\n"
    log.write(msg)
    return {"added": n_new, "skipped": n_skip, "failed": n_fail, "total": len(rows)}


EXIF_SCHEMA = """CREATE TABLE IF NOT EXISTS media_exif (rel TEXT PRIMARY KEY, ev TEXT, path TEXT, taken TEXT, taken_ts REAL,
    time_src TEXT, make TEXT, model TEXT, software TEXT, lat REAL, lon REAL, w INTEGER, h INTEGER, fields TEXT,
    deleted INTEGER, carved INTEGER)"""


def _exif_time(f: dict):
    import datetime as dt
    raw = f.get("DateTimeOriginal") or f.get("DateTimeDigitized") or f.get("DateTime")
    if not raw:
        return None, None
    try:
        d = dt.datetime.strptime(raw.strip()[:19], "%Y:%m:%d %H:%M:%S")
    except ValueError:
        return raw, None
    off = (f.get("OffsetTimeOriginal") or "").strip()
    m = __import__("re").fullmatch(r"([+-])(\d\d):?(\d\d)", off)
    if m:
        delta = dt.timedelta(hours=int(m.group(2)), minutes=int(m.group(3))) * (1 if m.group(1) == "+" else -1)
        u = (d - delta).replace(tzinfo=dt.timezone.utc)
        return u.strftime("%Y-%m-%d %H:%M:%S"), u.timestamp()
    # no offset recorded: camera local time, kept as written
    return d.strftime("%Y-%m-%d %H:%M:%S") + " (camera local)", d.replace(tzinfo=dt.timezone.utc).timestamp()


def build_exif(case, log) -> int:
    """Photo EXIF for every picture in the media set (capture time, camera, software, GPS)."""
    import json as _j
    from . import mediameta
    con = sqlite3.connect(catalog.db_path(case), timeout=120)
    con.execute("PRAGMA busy_timeout=120000")
    con.execute(f"PRAGMA journal_mode={journal_mode_for(catalog.db_path(case))}")
    con.execute(MANIFEST)
    con.execute(EXIF_SCHEMA)
    todo = con.execute("SELECT m.rel, m.ev, m.path, m.deleted, m.carved, f.mtime FROM media_set m LEFT JOIN files f "
                       "ON f.id=m.file_id WHERE m.category='Pictures' AND m.rel NOT IN (SELECT rel FROM media_exif)").fetchall()
    md = media_dir(case)
    n = 0
    for rel, ev, path, deleted, carved, mtime in todo:
        try:
            f = mediameta.image_meta(md / rel)
        except Exception as e:  # noqa: BLE001
            f = {"error": str(e)}
        taken, ts = _exif_time(f)
        src = "EXIF"
        if ts is None and mtime:
            import datetime as dt
            ts = float(mtime)
            taken = dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            src = "file modified"
        w = h = None
        if f.get("Dimensions"):
            try:
                w, h = (int(x) for x in f["Dimensions"].split(" × "))
            except ValueError:
                pass
        con.execute("INSERT OR REPLACE INTO media_exif VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (rel, ev, path, taken, ts, src, f.get("Make"), f.get("Model"), f.get("Software"),
                     f.get("GPS latitude"), f.get("GPS longitude"), w, h, _j.dumps(f, default=str), deleted, carved))
        n += 1
        if n % 500 == 0:
            con.commit()
            log.write(f"[exif] {n}/{len(todo)}\n")
            log.flush()
    con.commit()
    con.close()
    log.write(f"[exif] photo EXIF read for {n} new pictures\n")
    return n


def manifest_lookup(case, abs_path: str) -> dict | None:
    try:
        rel = Path(abs_path).resolve().relative_to(media_dir(case).resolve()).as_posix()
    except ValueError:
        return None
    con = sqlite3.connect(catalog.db_path(case), timeout=30)
    con.execute("PRAGMA busy_timeout=30000")
    con.row_factory = sqlite3.Row
    try:
        con.execute(MANIFEST)
        r = con.execute("SELECT * FROM media_set WHERE rel=?", (rel,)).fetchone()
        return dict(r) if r else None
    finally:
        con.close()


def stats(case) -> dict:
    p = catalog.db_path(case)
    if not p.exists():
        return {"files": 0}
    con = sqlite3.connect(p, timeout=30)
    try:
        con.execute(MANIFEST)
        r = con.execute("SELECT COUNT(*), SUM(size), SUM(deleted), SUM(carved), SUM(category='Pictures'), "
                        "SUM(category='Videos'), SUM(category='Audio') FROM media_set").fetchone()
        return {"files": r[0], "size": r[1] or 0, "deleted": r[2] or 0, "carved": r[3] or 0, "pictures": r[4] or 0,
                "videos": r[5] or 0, "audio": r[6] or 0}
    finally:
        con.close()


# --------------------------------------------------------------------------------- GLEAPP GUI host
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class GleappWeb:
    """GLEAPP's own review GUI (its Flask app, `gleapp web`), run on the media set's GLEAPP case and shown
    inside DFIR-AIO. Everything GLEAPP's window offers is there because it *is* GLEAPP's interface."""

    def __init__(self):
        self.proc = None
        self.port = None
        self.case_dir = None
        self.lock = threading.Lock()
        self.log = None

    def running(self) -> bool:
        return bool(self.proc and self.proc.poll() is None)

    def start(self, case_dir: Path, logfile: Path) -> str:
        with self.lock:
            if self.running() and self.case_dir == str(case_dir):
                return self.url()
            self.stop()
            t = tools.resolve("gleapp")
            if not t["installed"]:
                raise RuntimeError("Install GLEAPP from the Tools page first.")
            self.port = _free_port()
            logfile.parent.mkdir(parents=True, exist_ok=True)
            self.log = open(logfile, "a", encoding="utf-8")
            env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
            self.proc = subprocess.Popen([t["python"], t["path"], "-c", str(case_dir), "web", "--host", "127.0.0.1",
                                          "--port", str(self.port), "--no-browser"],
                                         cwd=str(Path(t["path"]).parent), stdout=self.log, stderr=subprocess.STDOUT,
                                         stdin=subprocess.DEVNULL, env=env, creationflags=NOWIN)
            self.case_dir = str(case_dir)
            deadline = time.time() + 90
            while time.time() < deadline:
                if self.proc.poll() is not None:
                    raise RuntimeError(f"GLEAPP's interface stopped while starting (see {logfile}).")
                try:
                    with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                        return self.url()
                except OSError:
                    time.sleep(0.3)
            raise RuntimeError("GLEAPP's interface didn't start within 90 seconds.")

    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        self.proc = None
        if self.log:
            try:
                self.log.close()
            except OSError:
                pass
            self.log = None


GLEAPP_WEB = GleappWeb()


def gleapp_steps(case, opts: dict) -> list:
    """GLEAPP init + hash lists + ingest of the media set, with the GLEAPP options from Data Options."""
    from .jobs import Step
    t = tools.resolve("gleapp")
    if not t["installed"]:
        raise RuntimeError("GLEAPP isn't installed (Tools page).")
    g = gleapp_case(case)
    base = [t["python"], t["path"], "-c", str(g), "--examiner", case.examiner]
    cwd = str(Path(t["path"]).parent)
    steps = [lambda job, log: GLEAPP_WEB.stop()]
    if not (g / "case.gleapp").exists():
        steps.append(Step(base + ["init", "--name", f"{case.info().get('number', '')} media"], "create GLEAPP case", cwd=cwd))
    for hs in [h.strip().strip('"') for h in (opts.get("hashsets") or "").splitlines() if h.strip()]:
        steps.append(Step(base + ["hashset", hs, "--kind", opts.get("hashset_kind") or "known"],
                          f"load hash list {Path(hs).name}", cwd=cwd, optional=True))
    ingest = base + ["ingest", str(media_dir(case)), "--keyframes", str(int(opts.get("keyframes") or 6)),
                     "--workers", str(int(opts.get("workers") or 4)),
                     "--cluster-threshold", str(int(opts.get("cluster_threshold") or 8)), "--no-find-members"]
    if opts.get("screen") is False:
        ingest.append("--no-screen")
    steps.append(Step(ingest, "GLEAPP: ingest + process the refined media set", cwd=cwd))
    return steps


def gleapp_to_bookmarks(case) -> dict:
    """Categorized / flagged / annotated GLEAPP items -> tagged evidence, with the provenance from the manifest."""
    from . import evreport, gleapp_ws
    g = gleapp_case(case)
    if not (g / "case.gleapp").exists():
        raise RuntimeError("No GLEAPP media case yet. Process the media first.")
    gc = gleapp_ws.GCase(str(g))
    n = 0
    try:
        cats = {c["code"]: c for c in gc.categories()}
        flagged = set()
        if gc.has("file_flags"):
            flagged = {r[0] for r in gc.con.execute("SELECT DISTINCT file_id FROM file_flags")}
        ids = [r[0] for r in gc.con.execute(
            "SELECT id FROM files WHERE (category IS NOT NULL AND category NOT IN (0,5)) OR (notes IS NOT NULL AND notes!='')")]
        for fid in sorted(set(ids) | flagged):
            snap = evreport.gleapp_snapshot(gc, fid)
            raw = gc.con.execute("SELECT path, category, notes FROM files WHERE id=?", (fid,)).fetchone()
            man = manifest_lookup(case, raw[0]) or {}
            cat = cats.get(raw[1]) or {}
            tag = "Evidence" if cat.get("notable") else "Bookmark"
            note = " · ".join(x for x in (f"GLEAPP category {raw[1]} {cat.get('name', '')}".strip() if raw[1] not in (None, 5) else "",
                                          raw[2] or "") if x)
            if man:
                snap["path"] = man["path"] + ("  (deleted)" if man["deleted"] else "") + ("  (carved)" if man["carved"] else "")
                snap["fields"]["Copy in media set"] = man["rel"]
                if man.get("md5") and not snap["hashes"].get("md5"):
                    snap["hashes"]["md5"] = man["md5"]
            case.store.bookmark_add(kind="media", ref=f"mediaset|{man.get('rel') or raw[0]}", evidence=man.get("ev", ""),
                                    title=snap["name"], tag=tag, note=note, examiner=case.examiner,
                                    tool="gleapp:GLEAPP media triage of the refined media set", source=snap["path"], data=snap)
            n += 1
    finally:
        gc.close()
    case.log("GLEAPP DECISIONS IMPORTED", f"{n} categorized/flagged media items added to tagged evidence")
    return {"imported": n}
