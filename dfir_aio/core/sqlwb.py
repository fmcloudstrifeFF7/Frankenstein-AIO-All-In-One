"""SQL workbench: read-only SQLite sessions over evidence databases, tool databases and the case's own
artifact database, with ATTACH so tables from different databases can be JOINed.

Evidence databases are always opened from a private copy in the case cache (with their -wal/-shm
siblings, so uncommitted WAL records are visible) - the original is never opened by SQLite, which
would otherwise be free to checkpoint into it.
"""
from __future__ import annotations

import csv
import hashlib
import re
import shutil
import sqlite3
import threading
import time
import uuid
from pathlib import Path

SESSIONS: dict[str, dict] = {}
_LOCK = threading.Lock()
MAX_ROWS = 10000

RECIPES = [
    {"name": "iOS Messages with sender/recipient (sms.db)", "needs": ["message", "handle"],
     "sql": "SELECT datetime(m.date/1000000000 + 978307200, 'unixepoch') AS sent_utc,\n"
            "       CASE m.is_from_me WHEN 1 THEN 'sent' ELSE 'received' END AS direction,\n"
            "       h.id AS contact, m.service, m.text\nFROM message m\nLEFT JOIN handle h ON h.ROWID = m.handle_id\n"
            "ORDER BY m.date DESC"},
    {"name": "iOS Messages by chat (sms.db)", "needs": ["message", "chat", "chat_message_join"],
     "sql": "SELECT c.chat_identifier, c.display_name,\n       datetime(m.date/1000000000 + 978307200, 'unixepoch') AS sent_utc,\n"
            "       m.is_from_me, m.text\nFROM chat c\nJOIN chat_message_join cmj ON cmj.chat_id = c.ROWID\n"
            "JOIN message m ON m.ROWID = cmj.message_id\nORDER BY c.chat_identifier, m.date"},
    {"name": "Android SMS (mmssms.db)", "needs": ["sms"],
     "sql": "SELECT datetime(date/1000, 'unixepoch') AS date_utc,\n       CASE type WHEN 1 THEN 'received' WHEN 2 THEN 'sent' ELSE type END AS direction,\n"
            "       address, body, read\nFROM sms ORDER BY date DESC"},
    {"name": "Chrome / Chromium history with visits (History)", "needs": ["urls", "visits"],
     "sql": "SELECT datetime(v.visit_time/1000000 - 11644473600, 'unixepoch') AS visited_utc,\n       u.url, u.title, u.visit_count\n"
            "FROM visits v JOIN urls u ON u.id = v.url\nORDER BY v.visit_time DESC"},
    {"name": "Firefox history (places.sqlite)", "needs": ["moz_places", "moz_historyvisits"],
     "sql": "SELECT datetime(h.visit_date/1000000, 'unixepoch') AS visited_utc, p.url, p.title\n"
            "FROM moz_historyvisits h JOIN moz_places p ON p.id = h.place_id\nORDER BY h.visit_date DESC"},
    {"name": "WhatsApp Android messages with chat (msgstore.db)", "needs": ["message", "chat", "jid"],
     "sql": "SELECT datetime(m.timestamp/1000, 'unixepoch') AS time_utc, j.raw_string AS chat, m.from_me, m.text_data\n"
            "FROM message m JOIN chat c ON c._id = m.chat_row_id JOIN jid j ON j._id = c.jid_row_id\nORDER BY m.timestamp DESC"},
    {"name": "Case artifacts: everything on the timeline", "needs": ["timeline", "tables"],
     "sql": "SELECT datetime(t.ts, 'unixepoch') AS time_utc, m.tool, m.grp, m.name AS artifact, t.col AS field, t.rid\n"
            "FROM timeline t JOIN tables m ON m.id = t.tid\nORDER BY t.ts"},
]

TIME_SNIPPETS = [
    {"label": "Unix seconds", "sql": "datetime({col}, 'unixepoch')"},
    {"label": "Unix milliseconds", "sql": "datetime({col}/1000, 'unixepoch')"},
    {"label": "Apple / Mac absolute (seconds since 2001)", "sql": "datetime({col} + 978307200, 'unixepoch')"},
    {"label": "Apple nanoseconds since 2001", "sql": "datetime({col}/1000000000 + 978307200, 'unixepoch')"},
    {"label": "Chrome / WebKit (µs since 1601)", "sql": "datetime({col}/1000000 - 11644473600, 'unixepoch')"},
    {"label": "Windows FILETIME (100 ns since 1601)", "sql": "datetime({col}/10000000 - 11644473600, 'unixepoch')"},
    {"label": "Firefox PRTime (µs since 1970)", "sql": "datetime({col}/1000000, 'unixepoch')"},
]


class SqlError(Exception):
    pass


def _copy_db(src: Path, cache: Path) -> Path:
    h = hashlib.sha1(str(src.resolve()).encode("utf-8", "replace")).hexdigest()[:16]
    d = cache / "sql" / h
    d.mkdir(parents=True, exist_ok=True)
    dst = d / (src.name if src.suffix else src.name + ".db")
    st = src.stat()
    stamp = d / ".stamp"
    sig = f"{st.st_size}:{st.st_mtime}"
    if not dst.exists() or not stamp.exists() or stamp.read_text() != sig:
        shutil.copy2(src, dst)
        for ext in ("-wal", "-shm", "-journal"):
            side = src.with_name(src.name + ext)
            tgt = dst.with_name(dst.name + ext)
            if side.exists():
                shutil.copy2(side, tgt)
            elif tgt.exists():
                tgt.unlink()
        stamp.write_text(sig)
    return dst


def _connect(path: Path, readonly_uri: bool) -> sqlite3.Connection:
    if readonly_uri:
        con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, check_same_thread=False)
    else:
        con = sqlite3.connect(str(path), check_same_thread=False)
    con.execute("PRAGMA query_only = ON")
    return con


def open_session(path: str, label: str, cache: Path, copy: bool = True) -> dict:
    p = Path(path)
    if not p.is_file():
        raise SqlError("Database file not found")
    with open(p, "rb") as f:
        if f.read(16) != b"SQLite format 3\x00":
            raise SqlError("Not a SQLite database (it may be encrypted, e.g. SQLCipher).")
    work = _copy_db(p, cache) if copy else p
    con = _connect(work, readonly_uri=not copy)
    try:
        con.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except sqlite3.DatabaseError as e:
        raise SqlError(f"Can't read this database: {e}")
    sid = uuid.uuid4().hex[:12]
    with _LOCK:
        SESSIONS[sid] = {"id": sid, "con": con, "label": label, "path": str(p), "work": str(work), "attached": {},
                         "lock": threading.Lock(), "cache": cache}
    return {"id": sid, "label": label, "path": str(p)}


def _get(sid: str) -> dict:
    s = SESSIONS.get(sid)
    if not s:
        raise SqlError("Session expired; open the database again.")
    return s


def attach(sid: str, path: str, alias: str, copy=True) -> dict:
    s = _get(sid)
    alias = re.sub(r"\W", "_", alias or "db2")[:30] or "db2"
    if alias.lower() in ("main", "temp") or alias in s["attached"]:
        raise SqlError("Choose a different alias.")
    p = Path(path)
    with open(p, "rb") as f:
        if f.read(16) != b"SQLite format 3\x00":
            raise SqlError("Not a SQLite database.")
    work = _copy_db(p, s["cache"]) if copy else p
    uri = f"file:{Path(work).as_posix()}?mode=ro"
    with s["lock"]:
        s["con"].execute("PRAGMA query_only = OFF")      # ATTACH itself is refused under query_only
        try:
            s["con"].execute("ATTACH DATABASE ? AS " + alias, (uri,))
        finally:
            s["con"].execute("PRAGMA query_only = ON")
    s["attached"][alias] = str(p)
    return schema(sid)


def schema(sid: str) -> dict:
    s = _get(sid)
    out = []
    with s["lock"]:
        con = s["con"]
        dbs = ["main"] + list(s["attached"])
        for db in dbs:
            for name, typ in con.execute(f"SELECT name, type FROM {db}.sqlite_master WHERE type IN ('table','view') "
                                         f"AND name NOT LIKE 'sqlite_%' ORDER BY type, name").fetchall():
                q = f'"{name}"' if db == "main" else f'{db}."{name}"'
                try:
                    cols = [{"name": r[1], "type": r[2], "pk": bool(r[5])}
                            for r in con.execute(f'PRAGMA {db}.table_info("{name}")')]
                except sqlite3.Error:
                    cols = []
                count = None
                if typ == "table":
                    try:
                        count = con.execute(f"SELECT COUNT(*) FROM {q}").fetchone()[0]
                    except sqlite3.Error:
                        pass
                out.append({"db": db, "name": name, "qualified": q, "type": typ, "columns": cols, "rows": count})
        fks = []
        for t in out:
            if t["type"] != "table":
                continue
            try:
                for r in con.execute(f'PRAGMA {t["db"]}.foreign_key_list("{t["name"]}")'):
                    fks.append({"table": t["qualified"], "column": r[3], "ref_table": r[2], "ref_column": r[4]})
            except sqlite3.Error:
                pass
    names = {t["name"] for t in out}
    recipes = [r for r in RECIPES if all(n in names for n in r["needs"])]
    return {"id": sid, "label": s["label"], "path": s["path"], "attached": s["attached"], "objects": out,
            "foreign_keys": fks, "recipes": recipes, "time_snippets": TIME_SNIPPETS}


WRITE_RE = re.compile(r"^\s*(insert|update|delete|replace|create|drop|alter|attach|detach|vacuum|reindex|"
                      r"pragma\s+\w+\s*=)", re.I)


def query(sid: str, sql: str, limit: int = 1000, timeout: float = 60.0) -> dict:
    s = _get(sid)
    sql = (sql or "").strip().rstrip(";")
    if not sql:
        raise SqlError("Enter a query.")
    if WRITE_RE.match(sql):
        raise SqlError("The workbench is read-only: SELECT / WITH / EXPLAIN / PRAGMA reads only.")
    limit = max(1, min(int(limit or 1000), MAX_ROWS))
    deadline = time.time() + timeout
    with s["lock"]:
        con = s["con"]
        con.set_progress_handler(lambda: 1 if time.time() > deadline else 0, 20000)
        t0 = time.time()
        try:
            cur = con.execute(sql)
            cols = [d[0] for d in cur.description] if cur.description else []
            rows = cur.fetchmany(limit + 1)
        except sqlite3.OperationalError as e:
            if "interrupted" in str(e):
                raise SqlError(f"Query stopped after {timeout:.0f} s.")
            raise SqlError(str(e))
        except sqlite3.Error as e:
            raise SqlError(str(e))
        finally:
            con.set_progress_handler(None, 0)
    truncated = len(rows) > limit
    rows = rows[:limit]
    return {"columns": cols, "rows": [[_cell(v) for v in r] for r in rows], "truncated": truncated,
            "elapsed_ms": int((time.time() - t0) * 1000), "count": len(rows)}


def _cell(v):
    if isinstance(v, bytes):
        if v.startswith(b"bplist00"):
            return f"<bplist {len(v)} bytes>"
        return "<blob " + str(len(v)) + " bytes> " + v[:32].hex()
    return v


def export_csv(sid: str, sql: str, dest: Path) -> int:
    s = _get(sid)
    if WRITE_RE.match(sql or ""):
        raise SqlError("read-only")
    with s["lock"]:
        cur = s["con"].execute(sql.strip().rstrip(";"))
        cols = [d[0] for d in cur.description]
        n = 0
        with open(dest, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f)
            w.writerow(cols)
            for r in cur:
                w.writerow([_cell(v) for v in r])
                n += 1
    return n


def close(sid: str):
    s = SESSIONS.pop(sid, None)
    if s:
        try:
            s["con"].close()
        except Exception:
            pass
