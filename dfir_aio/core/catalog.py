"""Queries over the case file catalog (<case>/catalog.db, built by modules/catalog_run.py).

Filter grammar (VESTIGEX-style column filters, applied to the whole catalog):
  text   invoice                 contains
  size   > 1 MB   < 500KB   1MB-5MB
  date   2024-05   > 2023   2024-01..2024-03   (on the chosen time column, UTC)
  yes/no for deleted, carved, mismatch
"""
from __future__ import annotations

import calendar
import datetime as dt
import re
import sqlite3
import threading
from pathlib import Path

CATEGORY_ORDER = ["Pictures", "Videos", "Audio", "Documents", "Plists, JSON & XML", "Databases", "Archives", "Executables", "E-mail",
                  "Configuration", "Text & logs", "Encrypted", "System artifacts", "Other"]
MEDIA_CATS = ("Pictures", "Videos")
COLS = ["id", "ev", "node", "path", "name", "ext", "size", "mtime", "atime", "ctime", "crtime", "deleted", "carved",
        "category", "type", "mime", "by_sig", "mismatch", "md5", "sha1", "sha256", "volume", "note"]
SORTABLE = {"name", "path", "size", "mtime", "atime", "ctime", "crtime", "type", "ev", "category", "deleted", "md5"}
_LOCK = threading.Lock()


def db_path(case) -> Path:
    return case.root / "catalog.db"


def connect(case) -> sqlite3.Connection | None:
    p = db_path(case)
    if not p.exists():
        return None
    con = sqlite3.connect(p, timeout=30, check_same_thread=False)
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA busy_timeout=20000")
    except sqlite3.OperationalError:
        pass
    _migrate(con)
    return con


def connect_ro(case) -> sqlite3.Connection | None:
    """Read-only connection for API endpoints: never writes (so it can't lock the file against a running job)
    and waits briefly if a writer holds the lock instead of failing."""
    p = db_path(case)
    if not p.exists():
        return None
    try:
        con = sqlite3.connect(f"file:{p.as_posix()}?mode=ro", uri=True, timeout=15, check_same_thread=False)
    except sqlite3.OperationalError:
        return None
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA busy_timeout=8000")
        con.execute("PRAGMA query_only=ON")
    except sqlite3.OperationalError:
        pass
    return con


def read_rows(con, sql, params=()):
    """Run a SELECT, returning [] if the table is missing or the file is momentarily locked."""
    try:
        return con.execute(sql, params).fetchall()
    except sqlite3.OperationalError:
        return []


_MIGRATED: set = set()
TYPE_V = "2"     # 1.3.6: plists/JSON/XML get their own category; documents named Word / Excel / PowerPoint / PDF / CSV


def _migrate(con):
    """Bring catalogs built by earlier versions up to the current type names (cheap, once per catalog)."""
    try:
        key = con.execute("PRAGMA database_list").fetchone()[2]
        if key in _MIGRATED:
            return
        con.execute("CREATE TABLE IF NOT EXISTS catalog_meta (k TEXT PRIMARY KEY, v TEXT)")
        r = con.execute("SELECT v FROM catalog_meta WHERE k='types'").fetchone()
        if r and r[0] == TYPE_V:
            _MIGRATED.add(key)
            return
        if not con.execute("SELECT name FROM sqlite_master WHERE name='files'").fetchone():
            return
        pjx = "Plists, JSON & XML"
        upd = [
            (pjx, "Plist (binary)", "type='Binary plist'"), (pjx, "Plist (XML)", "type='XML plist'"),
            (pjx, "Plist", "category='Configuration' AND type='PLIST'"),
            (pjx, "JSON", "category='Configuration' AND type IN ('JSON')"), (pjx, "XML", "category='Configuration' AND type='XML'"),
            ("Documents", "Word (DOCX)", "category='Documents' AND type='DOCX'"),
            ("Documents", "Word (DOC)", "category='Documents' AND type='DOC'"),
            ("Documents", "Excel (XLSX)", "category='Documents' AND type='XLSX'"),
            ("Documents", "Excel (XLS)", "category='Documents' AND type='XLS'"),
            ("Documents", "PowerPoint (PPTX)", "category='Documents' AND type='PPTX'"),
            ("Documents", "PowerPoint (PPT)", "category='Documents' AND (type='PPT' OR (type LIKE 'OLE%' AND ext IN ('.ppt','.pps')))"),
            ("Documents", "Word (DOC)", "category='Documents' AND type LIKE 'OLE%' AND ext IN ('.doc','.dot')"),
            ("Documents", "Excel (XLS)", "category='Documents' AND type LIKE 'OLE%' AND ext IN ('.xls','.xlt')"),
            ("Documents", "CSV", "ext='.csv' AND category IN ('Text & logs','Other')"),
            ("Documents", "CSV (tab-separated)", "ext='.tsv' AND category IN ('Text & logs','Other')"),
            (pjx, "JSON", "ext IN ('.json','.geojson') AND category IN ('Text & logs','Other')"),
            (pjx, "JSON lines", "ext='.jsonl' AND category IN ('Text & logs','Other')"),
        ]
        with con:
            for cat, typ, w in upd:
                con.execute(f"UPDATE files SET category=?, type=? WHERE {w}", (cat, typ))
            con.execute("INSERT OR REPLACE INTO catalog_meta VALUES('types', ?)", (TYPE_V,))
        _MIGRATED.add(key)
    except sqlite3.Error:
        pass


_UNITS = {"": 1, "b": 1, "k": 1024, "kb": 1024, "m": 1 << 20, "mb": 1 << 20, "g": 1 << 30, "gb": 1 << 30, "t": 1 << 40,
          "tb": 1 << 40}


def _bytes(s: str) -> int | None:
    m = re.fullmatch(r"\s*([\d.]+)\s*([kmgt]?b?)\s*", s.lower())
    if not m:
        return None
    return int(float(m.group(1)) * _UNITS.get(m.group(2), 1))


def _size_clause(expr: str):
    e = expr.strip()
    m = re.fullmatch(r"(.+?)\s*-\s*(.+)", e)
    if m and _bytes(m.group(1)) is not None and _bytes(m.group(2)) is not None:
        return "size BETWEEN ? AND ?", [_bytes(m.group(1)), _bytes(m.group(2))]
    m = re.fullmatch(r"(>=|<=|>|<|=)?\s*(.+)", e)
    if m and _bytes(m.group(2)) is not None:
        return f"size {m.group(1) or '='} ?", [_bytes(m.group(2))]
    return None


def _period(s: str) -> tuple[int, int] | None:
    s = s.strip()
    for fmt, step in (("%Y-%m-%d %H:%M", "minute"), ("%Y-%m-%d", "day"), ("%Y-%m", "month"), ("%Y", "year")):
        try:
            d = dt.datetime.strptime(s, fmt).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue
        if step == "year":
            e = d.replace(year=d.year + 1)
        elif step == "month":
            e = d.replace(year=d.year + (d.month == 12), month=d.month % 12 + 1)
        elif step == "day":
            e = d + dt.timedelta(days=1)
        else:
            e = d + dt.timedelta(minutes=1)
        return int(d.timestamp()), int(e.timestamp())
    return None


def _date_clause(col: str, expr: str):
    e = expr.strip()
    if ".." in e:
        a, b = (_period(x) for x in e.split("..", 1))
        if a and b:
            return f"{col} >= ? AND {col} < ?", [a[0], b[1]]
        return None
    m = re.fullmatch(r"(>=|<=|>|<)\s*(.+)", e)
    if m:
        p = _period(m.group(2))
        if not p:
            return None
        op = m.group(1)
        return {">": (f"{col} >= ?", [p[1]]), ">=": (f"{col} >= ?", [p[0]]),
                "<": (f"{col} < ?", [p[0]]), "<=": (f"{col} < ?", [p[1]])}[op]
    p = _period(e)
    return (f"{col} >= ? AND {col} < ?", [p[0], p[1]]) if p else None


def _yes(v: str) -> int | None:
    v = (v or "").strip().lower()
    return 1 if v in ("yes", "y", "1", "true") else 0 if v in ("no", "n", "0", "false") else None


def where(f: dict) -> tuple[str, list]:
    w, a = ["1=1"], []
    if f.get("category"):
        w.append("category=?"); a.append(f["category"])
    if f.get("type"):
        w.append("type=?"); a.append(f["type"])
    if f.get("ev"):
        evs = [x for x in str(f["ev"]).split(",") if x]
        w.append(f"ev IN ({','.join('?' * len(evs))})"); a += evs
    if f.get("media"):
        w.append("category IN ('Pictures','Videos')")
    for k in ("deleted", "carved", "mismatch"):
        y = _yes(str(f.get(k, "")))
        if y is not None:
            w.append(f"{k}=?"); a.append(y)
    for k in ("name", "path", "md5", "type_text", "note"):
        if f.get(k):
            col = "type" if k == "type_text" else k
            w.append(f"{col} LIKE ?"); a.append(f"%{f[k]}%")
    if f.get("q"):
        # Also match the embedded EXIF the details pane shows (camera make/model/software, e.g.
        # "Ray-Ban Meta Smart Glasses") which lives in the media_exif table, not the files row - so a
        # keyword like "Ray-Ban" finds photos taken with that device, not just filename/path/hash hits.
        w.append("(name LIKE ? OR path LIKE ? OR md5 LIKE ? OR sha1 LIKE ? OR sha256 LIKE ? "
                 "OR id IN (SELECT f2.id FROM files f2 JOIN media_exif m ON m.ev=f2.ev AND m.path=f2.path "
                 "WHERE m.make LIKE ? OR m.model LIKE ? OR m.software LIKE ? OR m.fields LIKE ?))")
        a += [f"%{f['q']}%"] * 2 + [f"{f['q'].lower()}%"] * 3 + [f"%{f['q']}%"] * 4
    if f.get("size"):
        c = _size_clause(f["size"])
        if c:
            w.append(c[0]); a += c[1]
    for col in ("mtime", "atime", "ctime", "crtime"):
        if f.get(col):
            c = _date_clause(col, f[col])
            if c:
                w.append(c[0]); a += c[1]
    return " AND ".join(w), a


def summary(case, ev: str = "") -> dict:
    con = connect(case)
    if not con:
        return {"built": False, "categories": [], "total": 0}
    try:
        w, a = where({"ev": ev})
        cats = {r[0]: {"category": r[0], "count": r[1], "size": r[2] or 0, "types": []}
                for r in con.execute(f"SELECT category, COUNT(*), SUM(size) FROM files WHERE {w} GROUP BY category", a)}
        for r in con.execute(f"SELECT category, type, COUNT(*) FROM files WHERE {w} GROUP BY category, type "
                             "ORDER BY COUNT(*) DESC", a):
            cats[r[0]]["types"].append({"type": r[1], "count": r[2]})
        tot = con.execute(f"SELECT COUNT(*), SUM(size), SUM(deleted), SUM(carved), SUM(mismatch), "
                          f"SUM(md5 IS NOT NULL) FROM files WHERE {w}", a).fetchone()
        runs = [dict(r) for r in con.execute("SELECT * FROM runs ORDER BY ev")]
        order = {c: i for i, c in enumerate(CATEGORY_ORDER)}
        return {"built": True, "categories": sorted(cats.values(), key=lambda c: order.get(c["category"], 99)),
                "total": tot[0], "size": tot[1] or 0, "deleted": tot[2] or 0, "carved": tot[3] or 0,
                "mismatch": tot[4] or 0, "hashed": tot[5] or 0, "runs": runs}
    finally:
        con.close()


def rows(case, f: dict, sort: str = "", desc: bool = False, offset: int = 0, limit: int = 200) -> dict:
    con = connect(case)
    if not con:
        return {"rows": [], "total": 0}
    try:
        w, a = where(f)
        total = con.execute(f"SELECT COUNT(*) FROM files WHERE {w}", a).fetchone()[0]
        order = f"{sort} {'DESC' if desc else 'ASC'}, id" if sort in SORTABLE else "path, id"
        rs = [dict(r) for r in con.execute(f"SELECT * FROM files WHERE {w} ORDER BY {order} LIMIT ? OFFSET ?",
                                           a + [min(int(limit), 2000), int(offset)])]
        return {"rows": rs, "total": total}
    finally:
        con.close()


def item(case, fid: int) -> dict | None:
    con = connect(case)
    if not con:
        return None
    try:
        r = con.execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
        if not r:
            return None
        d = dict(r)
        if d.get("md5"):
            d["same_hash"] = [dict(x) for x in con.execute(
                "SELECT id, ev, path, deleted, carved FROM files WHERE md5=? AND id!=? LIMIT 50", (d["md5"], fid))]
        return d
    finally:
        con.close()


def iso(t) -> str:
    if not t:
        return ""
    try:
        return dt.datetime.fromtimestamp(float(t), dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


# System / OS / app-bundle / cache media that bloat the media set (especially on an iOS or macOS full file
# system) and are not user content. Excluded from the refined media set + scans; File Types still lists them.
# System / OS / app-install media to keep OUT of the evidential media set. Matched against the lower-cased path
# with separators normalised to '/'. Patterns are grouped by platform; each targets that OS's system/install
# areas only and never a user-profile area, so the combined list is safe to apply to any evidence (iOS, Android,
# Windows or macOS) - an E01 disk image is filtered the same way a phone extraction is, with no OS guessing.
# User areas (Windows \Users\, macOS /Users/ incl. ~/Library, Android /data/data & /sdcard, the user's Recycle
# Bin SID) are deliberately NOT excluded, because recovered/deleted user media there is evidential.
MEDIA_EXCLUDE = [
    # --- iOS ---
    "/system/library/", "/system/", "mobileasset", "preinstalledassets", ".framework/", ".devicebundle/",
    ".bundle/", ".app/", "/applications/", "/library/caches/", "/caches/", "assets.car", "/usr/",
    "/private/var/db/", "/var/mobile/library/assistant/", "com.apple.", "/wallpaper/", "/carrierbundle",
    "/fonts/", "springboard",
    # --- Android (system/vendor/app-install only; /data/data, /data/media, /sdcard kept) ---
    "/system/app/", "/system/priv-app/", "/system/framework/", "/system/media/", "/system_ext/",
    "/vendor/", "/product/app/", "/apex/", "/dalvik-cache/", "/data/system/", "/data/resource-cache/",
    # --- Windows (OS + program install; \Users\ incl. AppData and user Recycle Bin SIDs kept) ---
    "/windows/", "/program files/", "/program files (x86)/", "/programdata/microsoft/",
    "/programdata/package cache/", "/system volume information/", "/$recycle.bin/s-1-5-18/",
    "/windows.old/", "/$windows.~bt/", "/$windows.~ws/", "/perflogs/", "/msocache/", "/$sysreset/",
    "/appiconcache/", "/explorer/thumbcache", "/iconcache",
    # --- macOS (system + app bundles + system var; /Users/ incl. ~/Library kept) ---
    "/system/applications/", "/system/volumes/", "/private/var/folders/", "/.spotlight-v100/",
    "/.documentrevisions-v100/", "/.fseventsd/", "/cores/",
]


def media_rows(case, cats=MEDIA_CATS, evs=None, exclude_system=True):
    con = connect(case)
    if not con:
        return []
    try:
        q = f"SELECT * FROM files WHERE category IN ({','.join('?' * len(cats))}) AND size > 0"
        a = list(cats)
        if evs:
            q += f" AND ev IN ({','.join('?' * len(evs))})"
            a += list(evs)
        if exclude_system:
            # Prepend '/' so a volume-root path stored without a leading slash (Windows E01: "Windows/System32/…",
            # "Users/bob/…") still matches a "/windows/"-style pattern, exactly as an iOS "/private/var/…" path does.
            for sub in MEDIA_EXCLUDE:
                q += " AND ('/' || replace(lower(path), '\\', '/')) NOT LIKE ?"
                a.append(f"%{sub}%")
        return [dict(r) for r in con.execute(q + " ORDER BY ev, path", a)]
    finally:
        con.close()
