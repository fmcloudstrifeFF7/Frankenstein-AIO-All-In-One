"""Hash sets shared by every case on this installation: known-file and alert lists (MD5 / SHA-1 / SHA-256 text or
CSV lists, NSRL RDSv3 SQLite databases, Project VIC / CAID VICS JSON exports with their categories), matched
against the case file catalog."""
from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
from pathlib import Path

from .config import data_dir

HEX = re.compile(r"\b([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
KIND = {32: "md5", 40: "sha1", 64: "sha256"}


def db() -> sqlite3.Connection:
    con = sqlite3.connect(data_dir() / "hashsets.db", timeout=30)
    con.executescript("""
CREATE TABLE IF NOT EXISTS sets (id INTEGER PRIMARY KEY, name TEXT, kind TEXT, source TEXT, count INTEGER, added TEXT,
    enabled INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS hashes (set_id INTEGER, hash TEXT, algo TEXT, category TEXT, name TEXT);
CREATE INDEX IF NOT EXISTS ix_hash ON hashes(hash);""")
    return con


def list_sets() -> list[dict]:
    con = db()
    con.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in con.execute("SELECT * FROM sets ORDER BY id")]
    finally:
        con.close()


def import_file(path: str, name: str, kind: str, log=None) -> dict:
    p = Path(path)
    con = db()
    cur = con.execute("INSERT INTO sets(name,kind,source,count,added) VALUES(?,?,?,?,?)",
                      (name or p.stem, kind, str(p), 0, dt.datetime.now().isoformat(timespec="seconds")))
    sid = cur.lastrowid
    n = 0
    buf = []

    def add(h, cat="", nm=""):
        nonlocal n
        h = h.lower()
        buf.append((sid, h, KIND.get(len(h), "?"), cat, nm))
        n += 1
        if len(buf) >= 20000:
            con.executemany("INSERT INTO hashes VALUES(?,?,?,?,?)", buf)
            buf.clear()
    head = open(p, "rb").read(16)
    if head.startswith(b"SQLite format 3"):                       # NSRL RDSv3
        src = sqlite3.connect(f"file:{p.as_posix()}?mode=ro", uri=True)
        tabs = {r[0].upper(): r[0] for r in src.execute("SELECT name FROM sqlite_master WHERE type in ('table','view')")}
        t = tabs.get("FILE") or tabs.get("METADATA")
        if not t:
            raise ValueError("Not an NSRL RDSv3 database (no FILE table).")
        cols = [r[1].lower() for r in src.execute(f'PRAGMA table_info("{t}")')]
        for col in ("sha256", "sha1", "md5"):
            if col in cols:
                namecol = "file_name" if "file_name" in cols else None
                for r in src.execute(f'SELECT {col}{", " + namecol if namecol else ""} FROM "{t}"'):
                    if r[0]:
                        add(r[0], "NSRL known", r[1] if namecol else "")
                break
        src.close()
    elif p.suffix.lower() == ".json":                               # Project VIC / CAID (VICS)
        data = json.loads(p.read_text("utf-8", "replace"))
        items = data.get("value") or data.get("Media") or (data if isinstance(data, list) else [])
        for it in items:
            cat = str(it.get("Category", it.get("category", "")))
            for k in ("SHA1", "MD5", "SHA256", "sha1", "md5", "sha256"):
                if it.get(k):
                    add(str(it[k]), cat, it.get("FileName") or "")
            for mf in it.get("MediaFiles") or []:
                for k in ("SHA1", "MD5"):
                    if mf.get(k):
                        add(str(mf[k]), cat, mf.get("FileName") or "")
    else:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                for h in HEX.findall(line):
                    add(h)
    if buf:
        con.executemany("INSERT INTO hashes VALUES(?,?,?,?,?)", buf)
    con.execute("UPDATE sets SET count=? WHERE id=?", (n, sid))
    con.commit()
    con.close()
    return {"id": sid, "count": n}


def delete(sid: int):
    con = db()
    con.execute("DELETE FROM hashes WHERE set_id=?", (sid,))
    con.execute("DELETE FROM sets WHERE id=?", (sid,))
    con.commit()
    con.close()


def matches(case, sid: int | None = None, limit=2000) -> dict:
    from . import catalog
    cp = catalog.db_path(case)
    if not cp.exists():
        return {"per_set": {}, "rows": []}
    con = sqlite3.connect(cp, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute(f"ATTACH DATABASE '{(data_dir() / 'hashsets.db').as_posix()}' AS hs")
    try:
        per = {r[0]: r[1] for r in con.execute(
            "SELECT h.set_id, COUNT(DISTINCT f.id) FROM files f JOIN hs.hashes h ON h.hash IN (f.md5, f.sha1, f.sha256) "
            "JOIN hs.sets s ON s.id=h.set_id AND s.enabled=1 GROUP BY h.set_id")}
        q = ("SELECT DISTINCT f.id, f.ev, f.node, f.path, f.name, f.category, f.type, f.size, f.deleted, f.carved, f.md5, "
             "s.name AS set_name, s.kind AS set_kind, h.category AS vic_category FROM files f JOIN hs.hashes h ON "
             "h.hash IN (f.md5, f.sha1, f.sha256) JOIN hs.sets s ON s.id=h.set_id AND s.enabled=1")
        a = []
        if sid:
            q += " WHERE s.id=?"
            a.append(sid)
        rows = [dict(r) for r in con.execute(q + " ORDER BY s.kind, f.path LIMIT ?", a + [limit])]
        return {"per_set": per, "rows": rows}
    finally:
        con.close()
