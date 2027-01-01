"""Unified artifact store: every tool's results normalised into one SQLite database per case.

<case>/artifacts.db
    tables      one row per imported artifact table (tool, category group, name, columns ...)
    t_<id>      the rows of that artifact, one real column per original column (TEXT)
    v_*         a readable view per table, for the SQL workbench (e.g. v_ileapp_sms_messages_12)
    fts         FTS5 index over every row (universal keyword search)
    timeline    one row per timestamp found in a row
    geo         one row per latitude/longitude pair found in a row
    tags        examiner bookmarks / notes on any row
    imported    which jobs have been imported
"""
from __future__ import annotations

import datetime as dt
import json
import re
import sqlite3
import threading
from pathlib import Path

from .config import journal_mode_for

GROUPS = [
    # (group, keywords matched against "tool category name" lower-case) - first match wins
    ("Smart Glasses", ["spectacular", "stella", "smart glasses", "ray-ban", "meta ai", "meta view"]),
    ("Audio Transcripts", ["transcript", "whisper"]),
    ("Detections & Alerts", ["sigma", "yara", "detection", "malfind", "alert", "hollow", "injected", "keyword hit",
                             "interesting item", "hash set hit", "hashset hit", "suspicious", "encryption detected"]),
    ("Keyword Search", ["keyword search", "keyword hits"]),
    ("Chats & Messages", ["message", "chat", "sms", "mms", "imessage", "whatsapp", "telegram", "signal", "snapchat",
                          "discord", "messenger", "conversation", "viber", "wickr", "kik", "line", "teams", "slack",
                          "skype", "threema", "instagram direct", "tiktok"]),
    ("Calls & Contacts", ["call", "contact", "address book", "addressbook", "phone book", "facetime", "voicemail"]),
    ("Email", ["email", "e-mail", "mail", "gmail", "outlook"]),
    ("Location & Travel", ["location", "gps", "geo", "wifi", "wi-fi", "map", "waze", "uber", "lyft", "life360",
                           "routined", "significant", "trackpoint", "bluetooth location", "cell tower", "airtag",
                           "find my"]),
    ("Web Related", ["browser", "web", "chrome", "safari", "firefox", "edge", "url", "download", "bookmark",
                     "cookie", "search term", "history", "brave", "opera", "cache"]),
    ("Media", ["photo", "media", "image", "video", "camera", "gleapp", "thumbnail", "screenshot", "ai image",
               "recording", "audio"]),
    ("Accounts & Identity", ["account", "user", "identity", "credential", "password", "keychain", "token", "apple id",
                             "google account", "identifier", "sam", "profile", "os account"]),
    ("Connected Devices & Network", ["device", "usb", "bluetooth", "network", "netscan", "netstat", "socket",
                                     "interface", "airdrop", "paired", "arp", "dns", "connection"]),
    ("Applications", [" app", "application", "program", "installed", "package", "prefetch", "amcache", "shimcache",
                      "userassist", "bam", "knowledgec", "biome", "usage", "screen time", "jumplist", "lnk",
                      "recent", "runkeys", "startup", "service", "task", "process", "pslist", "pstree", "cmdline",
                      "svcscan", "dll"]),
    ("Documents", ["document", "note", "pdf", "office", "calendar", "reminder", "word", "excel", "text file"]),
    ("File System", ["file", "folder", "inventory", "deleted", "recycle", "mft", "shellbag", "tsk", "listing"]),
    ("Operating System", ["system", "os ", "registry", "event", "log", "evtx", "timezone", "battery", "settings",
                          "power", "boot", "update", "crash", "info", "sru", "windows", "android", "ios",
                          "notification", "notifications"]),
]
GROUP_ORDER = [g for g, _ in GROUPS] + ["Memory", "Other"]

TIME_NAME = re.compile(r"(time|date|timestamp|_ts$|^ts$|created|modified|accessed|changed|last_|first_|start|end|"
                       r"visited|sent|received|read|birth|when)", re.I)
LAT_NAME = re.compile(r"^(lat|latitude|gps_lat|gps latitude|.*latitude)$", re.I)
LON_NAME = re.compile(r"^(lon|lng|long|longitude|gps_lon|gps longitude|.*longitude)$", re.I)
ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2}| UTC| GMT)?$")
MIN_TS, MAX_TS = 631152000, 4102444800        # 1990-01-01 .. 2100-01-01


_LINE_FALSE = ("timeline", "command line", "cmdline", "command-line", "pipeline", "outline", "headline",
               "deadline", "online", "offline", "baseline", "underline", "guideline", "newline", "redline",
               "hotline", "byline", "airline", "lifeline")


def group_for(tool: str, category: str, name: str) -> str:
    if tool == "volatility3":
        return "Memory"
    hay = f" {tool} {category} {name} ".lower()
    # "slack" means the Slack chat app, EXCEPT NTFS slack space / $I30 index slack (a file-system artifact).
    fs_ctx = any(x in hay for x in ("$i30", "index slack", "slack space", " ntfs", " mft", " usn", "file system"))
    for g, kws in GROUPS:
        for k in kws:
            if k not in hay:
                continue
            if g == "Chats & Messages":
                if k == "slack" and fs_ctx:
                    continue                                   # NTFS slack space, not Slack
                if k == "line" and (not re.search(r"\bline\b", hay) or any(f in hay for f in _LINE_FALSE)):
                    continue                                   # timeline / command line / pipeline, not the LINE app
            return g
    return "Other"


def to_epoch(v) -> int | None:
    """Best-effort conversion of a cell to epoch seconds (UTC)."""
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        x = float(v)
        for div in (1, 1000, 1_000_000):             # s, ms, us
            if MIN_TS <= x / div <= MAX_TS:
                return int(x / div)
        return None
    s = str(v).strip()
    if len(s) < 10 or len(s) > 40:
        return None
    if s[:4].isdigit() and s[4] == "-" and ISO_RE.match(s):
        try:
            t = s.replace(" UTC", "+00:00").replace(" GMT", "+00:00").replace("Z", "+00:00")
            d = dt.datetime.fromisoformat(t.replace(" ", "T", 1))
            if d.tzinfo is None:
                d = d.replace(tzinfo=dt.timezone.utc)
            e = int(d.timestamp())
            return e if MIN_TS <= e <= MAX_TS else None
        except ValueError:
            return None
    if s.replace(".", "", 1).isdigit():
        return to_epoch(float(s))
    return None


def iso(e: int | float | None) -> str:
    if e is None:
        return ""
    try:
        return dt.datetime.fromtimestamp(float(e), dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def sql_ident(name: str, used: set) -> str:
    base = re.sub(r"[^\w]+", "_", str(name)).strip("_").lower() or "col"
    if base[0].isdigit():
        base = "c_" + base
    if base in ("rowid", "_rid", "oid", "_rowid_"):
        base = base + "_"
    n, i = base, 2
    while n in used:
        n, i = f"{base}_{i}", i + 1
    used.add(n)
    return n


def _flat(v):
    if v is None:
        return None
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, default=str)
    if isinstance(v, bytes):
        return v.hex()
    return v


SCHEMA = """
CREATE TABLE IF NOT EXISTS tables (
    id INTEGER PRIMARY KEY, job INTEGER, evidence TEXT, tool TEXT, grp TEXT, category TEXT, name TEXT,
    tbl TEXT, view TEXT, columns TEXT, time_cols TEXT, media_cols TEXT, rows INTEGER, source TEXT,
    report TEXT, imported TEXT, base_dir TEXT);
CREATE TABLE IF NOT EXISTS imported (job INTEGER PRIMARY KEY, ts TEXT, tables INTEGER, rows INTEGER, error TEXT);
CREATE TABLE IF NOT EXISTS timeline (ts INTEGER, tid INTEGER, rid INTEGER, col TEXT);
CREATE INDEX IF NOT EXISTS idx_tl_ts ON timeline(ts);
CREATE INDEX IF NOT EXISTS idx_tl_tid ON timeline(tid);
CREATE TABLE IF NOT EXISTS geo (lat REAL, lon REAL, ts INTEGER, tid INTEGER, rid INTEGER);
CREATE INDEX IF NOT EXISTS idx_geo_tid ON geo(tid);
CREATE TABLE IF NOT EXISTS tags (tid INTEGER, rid INTEGER, tag TEXT, note TEXT, ts TEXT, examiner TEXT,
    PRIMARY KEY (tid, rid, tag));
CREATE TABLE IF NOT EXISTS bookmarks (
    id INTEGER PRIMARY KEY, kind TEXT, ref TEXT, evidence TEXT, title TEXT, tag TEXT, note TEXT, ts TEXT,
    examiner TEXT, tool TEXT, source TEXT, data TEXT, UNIQUE(kind, ref, tag));
"""


class ArtifactStore:
    MAX_ROWS = 500_000          # per table
    FTS_MAX_ROWS = 300_000      # per table

    def __init__(self, path: Path):
        self.path = Path(path)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, cached_statements=0)
        self.db.row_factory = sqlite3.Row
        self.db.execute(f"PRAGMA journal_mode={journal_mode_for(self.path)}")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)
        self.fts = True
        try:
            self.db.execute("CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(body, tid UNINDEXED, rid UNINDEXED, "
                            "tokenize='unicode61 remove_diacritics 2')")
        except sqlite3.OperationalError:
            self.fts = False
            self.db.execute("CREATE TABLE IF NOT EXISTS fts (body TEXT, tid INTEGER, rid INTEGER)")
        self._heal_chat_groups()

    def _heal_chat_groups(self):
        """Move tables wrongly bucketed under 'Chats & Messages' (e.g. NTFS '$I30 Index Slack' matched 'slack',
        Windows 'Notifications' matched 'notification') to the correct group, re-evaluating with the current
        group_for rules. Runs on open so existing cases self-correct after a rules fix; real chats are kept."""
        try:
            with self.lock:
                rows = self.db.execute(
                    "SELECT id, tool, category, name FROM tables WHERE grp='Chats & Messages'").fetchall()
                for r in rows:
                    ng = group_for(r["tool"] or "", r["category"] or "", r["name"] or "")
                    if ng != "Chats & Messages":
                        self.db.execute("UPDATE tables SET grp=? WHERE id=?", (ng, r["id"]))
        except sqlite3.Error:
            pass

    def close(self):
        with self.lock:
            self.db.close()

    # ------------------------------------------------------------------ writing
    def is_imported(self, job: int) -> bool:
        with self.lock:
            return self.db.execute("SELECT 1 FROM imported WHERE job=?", (job,)).fetchone() is not None

    def forget_job(self, job: int) -> None:
        with self.lock:
            for r in self.db.execute("SELECT id, tbl, view FROM tables WHERE job=?", (job,)).fetchall():
                self._drop_table(r)
            self.db.execute("DELETE FROM imported WHERE job=?", (job,))

    def _drop_table(self, r):
        self.db.execute(f'DROP VIEW IF EXISTS "{r["view"]}"')
        self.db.execute(f'DROP TABLE IF EXISTS "{r["tbl"]}"')
        for t in ("timeline", "geo", "tags", "fts"):
            self.db.execute(f"DELETE FROM {t} WHERE tid=?", (r["id"],))
        self.db.execute("DELETE FROM tables WHERE id=?", (r["id"],))

    def mark_imported(self, job: int, tables: int, rows: int, error: str = "") -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO imported VALUES(?,?,?,?,?)",
                            (job, dt.datetime.now().isoformat(timespec="seconds"), tables, rows, error))

    def add_table(self, *, job: int, evidence: str, tool: str, category: str, name: str, columns: list,
                  rows, source: str = "", report: str = "", time_cols: list | None = None,
                  media_cols: list | None = None, group: str | None = None, timeline: bool = True,
                  base_dir: str = "", epoch_cols: list | None = None) -> dict:
        """rows: iterable of sequences (aligned with columns) or dicts keyed by column name.
        epoch_cols: columns holding epoch numbers to be rendered as ISO text."""
        columns = [str(c) for c in columns]
        if not columns:
            return {"rows": 0}
        used: set = set()
        idents = [sql_ident(c, used) for c in columns]
        epoch_idx = {columns.index(c) for c in (epoch_cols or []) if c in columns}
        with self.lock:
            cur = self.db.execute(
                "INSERT INTO tables(job,evidence,tool,grp,category,name,columns,rows,source,report,imported,base_dir)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (job, evidence, tool, group or group_for(tool, category, name), category, name,
                 json.dumps(columns), 0, source, report, dt.datetime.now().isoformat(timespec="seconds"), base_dir))
            tid = cur.lastrowid
            tbl = f"t_{tid}"
            vname = "v_" + re.sub(r"[^\w]+", "_", f"{tool}_{name}").strip("_").lower()[:60] + f"_{tid}"
            cols_sql = ", ".join(f'"{c}"' for c in idents)
            self.db.execute(f'CREATE TABLE "{tbl}" (_rid INTEGER PRIMARY KEY, '
                            + ", ".join(f'"{c}"' for c in idents) + ")")
            self.db.execute(f'CREATE VIEW "{vname}" AS SELECT _rid, '
                            + ", ".join(f'"{i}" AS "{c.replace(chr(34), "")}"' for i, c in zip(idents, columns))
                            + f' FROM "{tbl}"')
            ins = f'INSERT INTO "{tbl}" (_rid, {cols_sql}) VALUES (?, {",".join("?" * len(idents))})'
            n = 0
            batch, fts_batch = [], []
            sample = []
            self.db.execute("BEGIN")
            try:
                for row in rows:
                    if isinstance(row, dict):
                        vals = [_flat(row.get(c)) for c in columns]
                    else:
                        vals = [_flat(v) for v in list(row)[:len(columns)]]
                        vals += [None] * (len(columns) - len(vals))
                    for i in epoch_idx:
                        if isinstance(vals[i], (int, float)):
                            vals[i] = iso(vals[i]) or vals[i]
                    n += 1
                    batch.append((n, *vals))
                    if n <= self.FTS_MAX_ROWS:
                        body = " | ".join(str(v) for v in vals if v not in (None, ""))
                        if body:
                            fts_batch.append((body[:20000], tid, n))
                    if len(sample) < 200:
                        sample.append(vals)
                    if len(batch) >= 5000:
                        self.db.executemany(ins, batch)
                        self.db.executemany("INSERT INTO fts(body, tid, rid) VALUES(?,?,?)", fts_batch)
                        batch.clear()
                        fts_batch.clear()
                    if n >= self.MAX_ROWS:
                        break
                if batch:
                    self.db.executemany(ins, batch)
                if fts_batch:
                    self.db.executemany("INSERT INTO fts(body, tid, rid) VALUES(?,?,?)", fts_batch)
                # timestamps / geo
                tcols = time_cols if time_cols is not None else self._guess_time_cols(columns, sample)
                tcols = [c for c in tcols if c in columns][:3]
                lat_i, lon_i = self._guess_geo(columns, sample)
                if timeline and tcols and n:
                    for c in tcols:
                        ci = idents[columns.index(c)]
                        self._fill_timeline(tbl, tid, ci, c)
                if lat_i is not None and n:
                    first_t = idents[columns.index(tcols[0])] if tcols else None
                    self._fill_geo(tbl, tid, idents[lat_i], idents[lon_i], first_t)
                self.db.execute("UPDATE tables SET tbl=?, view=?, rows=?, time_cols=?, media_cols=? WHERE id=?",
                                (tbl, vname, n, json.dumps(tcols), json.dumps(media_cols or []), tid))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return {"id": tid, "rows": n}

    def _guess_time_cols(self, columns, sample) -> list:
        out = []
        for i, c in enumerate(columns):
            vals = [r[i] for r in sample if r[i] not in (None, "")]
            if not vals:
                continue
            hits = sum(1 for v in vals[:60] if to_epoch(v) is not None)
            named = bool(TIME_NAME.search(c))
            numeric = all(isinstance(v, (int, float)) or (isinstance(v, str) and v.replace(".", "", 1).isdigit())
                          for v in vals[:60])
            if hits >= max(1, len(vals[:60]) * 0.6) and (named or not numeric):
                out.append(c)
        return out

    def _guess_geo(self, columns, sample):
        lat = next((i for i, c in enumerate(columns) if LAT_NAME.match(c.strip())), None)
        lon = next((i for i, c in enumerate(columns) if LON_NAME.match(c.strip())), None)
        if lat is None or lon is None:
            return None, None
        ok = 0
        for r in sample:
            try:
                a, b = float(r[lat]), float(r[lon])
                if -90 <= a <= 90 and -180 <= b <= 180 and (a or b):
                    ok += 1
            except (TypeError, ValueError):
                pass
        return (lat, lon) if ok else (None, None)

    def _fill_timeline(self, tbl, tid, ident, colname):
        rows = self.db.execute(f'SELECT _rid, "{ident}" FROM "{tbl}" WHERE "{ident}" IS NOT NULL AND "{ident}" != ""')
        batch = []
        for rid, v in rows:
            e = to_epoch(v)
            if e is None and isinstance(v, str):
                try:
                    e = to_epoch(float(v))
                except ValueError:
                    e = None
            if e is not None:
                batch.append((e, tid, rid, colname))
            if len(batch) >= 10000:
                self.db.executemany("INSERT INTO timeline VALUES(?,?,?,?)", batch)
                batch.clear()
        if batch:
            self.db.executemany("INSERT INTO timeline VALUES(?,?,?,?)", batch)

    def _fill_geo(self, tbl, tid, lat, lon, tcol):
        sel = f'SELECT _rid, "{lat}", "{lon}"' + (f', "{tcol}"' if tcol else ", NULL") + f' FROM "{tbl}"'
        batch = []
        for rid, a, b, t in self.db.execute(sel):
            try:
                a, b = float(a), float(b)
            except (TypeError, ValueError):
                continue
            if -90 <= a <= 90 and -180 <= b <= 180 and (a or b):
                batch.append((a, b, to_epoch(t), tid, rid))
        if batch:
            self.db.executemany("INSERT INTO geo VALUES(?,?,?,?,?)", batch)

    # ------------------------------------------------------------------ reading
    def table_meta(self, tid: int) -> dict | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM tables WHERE id=?", (tid,)).fetchone()
        if not r:
            return None
        d = dict(r)
        for k in ("columns", "time_cols", "media_cols"):
            d[k] = json.loads(d[k] or "[]")
        return d

    def tree(self, evidence: str | None = None) -> list[dict]:
        q = "SELECT id, evidence, tool, grp, category, name, rows, job FROM tables WHERE rows > 0"
        args = []
        if evidence:
            q += " AND evidence=?"
            args.append(evidence)
        with self.lock:
            rows = [dict(r) for r in self.db.execute(q + " ORDER BY name", args)]
            tags = dict(self.db.execute("SELECT tid, COUNT(*) FROM tags GROUP BY tid").fetchall())
        groups: dict[str, dict] = {}
        for r in rows:
            r["tagged"] = tags.get(r["id"], 0)
            g = groups.setdefault(r["grp"], {"group": r["grp"], "count": 0, "tables": []})
            g["count"] += r["rows"]
            g["tables"].append(r)
        order = {g: i for i, g in enumerate(GROUP_ORDER)}
        return sorted(groups.values(), key=lambda g: order.get(g["group"], 99))

    def rows(self, tid: int, offset=0, limit=100, q="", sort=None, desc=False, tagged=False) -> dict:
        m = self.table_meta(tid)
        if not m:
            return {"columns": [], "rows": [], "total": 0}
        cols = m["columns"]
        with self.lock:
            idents = [r[1] for r in self.db.execute(f'PRAGMA table_info("{m["tbl"]}")')][1:]
            where, args = [], []
            if q:
                rids = self._fts_rids(q, tid)
                if rids is None:          # fallback LIKE
                    where.append("(" + " OR ".join(f'CAST("{i}" AS TEXT) LIKE ?' for i in idents) + ")")
                    args += [f"%{q}%"] * len(idents)
                else:
                    if not rids:
                        return {"columns": cols, "rows": [], "total": 0, "meta": m}
                    where.append(f"_rid IN ({','.join(str(int(x)) for x in rids[:50000])})")
            if tagged:
                where.append(f"_rid IN (SELECT rid FROM tags WHERE tid={int(tid)})")
            wsql = (" WHERE " + " AND ".join(where)) if where else ""
            total = self.db.execute(f'SELECT COUNT(*) FROM "{m["tbl"]}"{wsql}', args).fetchone()[0]
            order = " ORDER BY _rid"
            if sort is not None and 0 <= int(sort) < len(idents):
                order = f' ORDER BY "{idents[int(sort)]}" {"DESC" if desc else "ASC"}, _rid'
            data = self.db.execute(f'SELECT * FROM "{m["tbl"]}"{wsql}{order} LIMIT ? OFFSET ?',
                                   (*args, int(limit), int(offset))).fetchall()
            rid_list = [r[0] for r in data]
            tagmap = {}
            if rid_list:
                for t in self.db.execute(f"SELECT rid, tag, note FROM tags WHERE tid=? AND rid IN "
                                         f"({','.join(str(x) for x in rid_list)})", (tid,)):
                    tagmap.setdefault(t[0], []).append({"tag": t[1], "note": t[2]})
        return {"columns": cols, "rows": [{"_rid": r[0], "cells": list(r)[1:], "tags": tagmap.get(r[0], [])}
                                          for r in data], "total": total, "meta": m}

    def row(self, tid: int, rid: int) -> dict | None:
        m = self.table_meta(tid)
        if not m:
            return None
        with self.lock:
            r = self.db.execute(f'SELECT * FROM "{m["tbl"]}" WHERE _rid=?', (rid,)).fetchone()
            tags = [dict(t) for t in self.db.execute("SELECT tag, note, ts, examiner FROM tags WHERE tid=? AND rid=?",
                                                     (tid, rid))]
        if not r:
            return None
        return {"meta": m, "rid": rid, "values": dict(zip(m["columns"], list(r)[1:])), "tags": tags}

    @staticmethod
    def fts_query(q: str) -> str:
        toks = re.findall(r'"[^"]+"|\S+', q.strip())
        out = []
        for t in toks:
            if t.startswith('"') and t.endswith('"') and len(t) > 2:
                out.append('"' + t[1:-1].replace('"', '') + '"')
            else:
                t = t.replace('"', "")
                if t:
                    out.append(f'"{t}"*')
        return " ".join(out)

    def _fts_rids(self, q: str, tid: int):
        if not self.fts:
            return None
        try:
            return [r[0] for r in self.db.execute("SELECT rid FROM fts WHERE fts MATCH ? AND tid=? LIMIT 50000",
                                                  (self.fts_query(q), tid))]
        except sqlite3.OperationalError:
            return None

    def search(self, q: str, per_table=5, max_tables=60) -> dict:
        if not q.strip():
            return {"groups": [], "total": 0}
        with self.lock:
            metas = {r["id"]: dict(r) for r in self.db.execute("SELECT id, evidence, tool, grp, name, rows FROM tables")}
            groups: dict[int, dict] = {}
            total = 0
            if self.fts:
                try:
                    cur = self.db.execute(
                        "SELECT tid, rid, snippet(fts, 0, '[[', ']]', ' … ', 18) FROM fts WHERE fts MATCH ? "
                        "ORDER BY rank LIMIT 20000", (self.fts_query(q),))
                except sqlite3.OperationalError as e:
                    return {"groups": [], "total": 0, "error": str(e)}
            else:
                cur = self.db.execute("SELECT tid, rid, substr(body, 1, 200) FROM fts WHERE body LIKE ? LIMIT 20000",
                                      (f"%{q}%",))
            for tid, rid, snip in cur:
                total += 1
                g = groups.get(tid)
                if g is None:
                    if len(groups) >= max_tables or tid not in metas:
                        continue
                    g = groups[tid] = {**metas[tid], "hits": 0, "items": []}
                g["hits"] += 1
                if len(g["items"]) < per_table:
                    g["items"].append({"rid": rid, "snippet": snip})
        out = sorted(groups.values(), key=lambda g: -g["hits"])
        return {"groups": out, "total": total, "capped": total >= 20000}

    def stats(self) -> dict:
        with self.lock:
            tot = self.db.execute("SELECT COUNT(*), COALESCE(SUM(rows),0) FROM tables WHERE rows>0").fetchone()
            by_group = [dict(r) for r in self.db.execute(
                "SELECT grp, COUNT(*) AS tables, SUM(rows) AS rows FROM tables WHERE rows>0 GROUP BY grp")]
            by_tool = [dict(r) for r in self.db.execute(
                "SELECT tool, COUNT(*) AS tables, SUM(rows) AS rows FROM tables WHERE rows>0 GROUP BY tool")]
            by_ev = [dict(r) for r in self.db.execute(
                "SELECT evidence, COUNT(*) AS tables, SUM(rows) AS rows FROM tables WHERE rows>0 GROUP BY evidence")]
            top = [dict(r) for r in self.db.execute(
                "SELECT id, tool, grp, name, evidence, rows FROM tables WHERE rows>0 AND tool NOT IN "
                "('inventory','sleuthkit','gleapp') ORDER BY rows DESC LIMIT 12")]
            tl = self.db.execute("SELECT COUNT(*), MIN(ts), MAX(ts) FROM timeline").fetchone()
            ng = self.db.execute("SELECT COUNT(*) FROM geo").fetchone()[0]
            ntag = self.db.execute("SELECT COUNT(*) FROM tags").fetchone()[0]
        order = {g: i for i, g in enumerate(GROUP_ORDER)}
        by_group.sort(key=lambda g: order.get(g["grp"], 99))
        return {"tables": tot[0], "rows": tot[1], "by_group": by_group, "by_tool": by_tool, "by_evidence": by_ev,
                "top": top, "timeline_events": tl[0], "geo_points": ng, "tagged": ntag}

    def histogram(self, buckets=60, evidence=None) -> dict:
        with self.lock:
            cond, args = "", []
            if evidence:
                cond = " WHERE tid IN (SELECT id FROM tables WHERE evidence=?)"
                args = [evidence]
            n = self.db.execute(f"SELECT COUNT(*) FROM timeline{cond}", args).fetchone()[0]
            if not n:
                return {"bins": [], "start": None, "end": None, "total": 0}
            # trim 1% outliers on each side so a stray 1990 or 2099 value doesn't flatten the chart
            lo = self.db.execute(f"SELECT ts FROM timeline{cond} ORDER BY ts LIMIT 1 OFFSET ?",
                                 (*args, int(n * 0.01))).fetchone()[0]
            hi = self.db.execute(f"SELECT ts FROM timeline{cond} ORDER BY ts LIMIT 1 OFFSET ?",
                                 (*args, max(0, int(n * 0.99) - 1))).fetchone()[0]
            if hi <= lo:
                hi = lo + 86400
            step = max(3600, (hi - lo) // buckets + 1)
            q = (f"SELECT (ts - ?) / ? AS b, COUNT(*) FROM timeline{cond}{' AND' if cond else ' WHERE'} "
                 f"ts BETWEEN ? AND ? GROUP BY b ORDER BY b")
            data = dict(self.db.execute(q, (lo, step, *args, lo, hi)).fetchall())
        bins = [{"start": lo + i * step, "end": lo + (i + 1) * step, "count": data.get(i, 0)}
                for i in range(int((hi - lo) // step) + 1)]
        return {"bins": bins, "start": lo, "end": hi, "step": step, "total": n}

    def timeline(self, start=None, end=None, offset=0, limit=200, q="", evidence=None, group=None) -> dict:
        where, args = [], []
        if start is not None:
            where.append("t.ts >= ?")
            args.append(int(start))
        if end is not None:
            where.append("t.ts < ?")
            args.append(int(end))
        if evidence:
            where.append("m.evidence = ?")
            args.append(evidence)
        if group:
            where.append("m.grp = ?")
            args.append(group)
        with self.lock:
            if q and self.fts:
                try:
                    where.append("(t.tid, t.rid) IN (SELECT tid, rid FROM fts WHERE fts MATCH ?)")
                    args.append(self.fts_query(q))
                except sqlite3.OperationalError:
                    pass
            wsql = (" WHERE " + " AND ".join(where)) if where else ""
            base = f"FROM timeline t JOIN tables m ON m.id = t.tid{wsql}"
            total = self.db.execute(f"SELECT COUNT(*) {base}", args).fetchone()[0]
            ev = self.db.execute(f"SELECT t.ts, t.tid, t.rid, t.col, m.name, m.tool, m.grp, m.evidence {base} "
                                 f"ORDER BY t.ts LIMIT ? OFFSET ?", (*args, int(limit), int(offset))).fetchall()
            out = []
            cache = {}
            for ts, tid, rid, col, name, tool, grp, evid in ev:
                if tid not in cache:
                    cache[tid] = self.table_meta(tid)
                m = cache[tid]
                r = self.db.execute(f'SELECT * FROM "{m["tbl"]}" WHERE _rid=?', (rid,)).fetchone()
                vals = list(r)[1:] if r else []
                summary = " · ".join(f"{c}: {v}" for c, v in zip(m["columns"], vals)
                                     if v not in (None, "") and c != col)[:400]
                out.append({"ts": ts, "time": iso(ts), "tid": tid, "rid": rid, "field": col, "artifact": name,
                            "tool": tool, "group": grp, "evidence": evid, "summary": summary})
        return {"events": out, "total": total}

    def geo_points(self, limit=20000) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT g.lat, g.lon, g.ts, g.tid, g.rid, m.name, m.evidence FROM geo g "
                                   "JOIN tables m ON m.id=g.tid LIMIT ?", (limit,)).fetchall()
        return [{"lat": r[0], "lon": r[1], "ts": r[2], "time": iso(r[2]), "tid": r[3], "rid": r[4],
                 "artifact": r[5], "evidence": r[6]} for r in rows]

    def tag(self, tid: int, rid: int, tag: str, note: str, examiner: str, remove=False) -> None:
        with self.lock:
            if remove:
                self.db.execute("DELETE FROM tags WHERE tid=? AND rid=? AND tag=?", (tid, rid, tag))
            else:
                self.db.execute("INSERT OR REPLACE INTO tags VALUES(?,?,?,?,?,?)",
                                (tid, rid, tag, note, dt.datetime.now().isoformat(timespec="seconds"), examiner))

    # ---- bookmarks: tagged items that are not artifact-table rows (files, GLEAPP media, Crush-parsed records).
    # `data` is a JSON snapshot taken when the item was tagged: hashes, metadata, field values, local copy path.
    def bookmark_add(self, *, kind: str, ref: str, evidence: str, title: str, tag: str, note: str, examiner: str,
                     tool: str, source: str, data: dict) -> int:
        with self.lock:
            self.db.execute("INSERT INTO bookmarks(kind,ref,evidence,title,tag,note,ts,examiner,tool,source,data) "
                            "VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(kind,ref,tag) DO UPDATE SET note=excluded.note, "
                            "ts=excluded.ts, examiner=excluded.examiner, data=excluded.data",
                            (kind, ref, evidence, title, tag, note, dt.datetime.now().isoformat(timespec="seconds"),
                             examiner, tool, source, json.dumps(data, ensure_ascii=False, default=str)))
            return self.db.execute("SELECT id FROM bookmarks WHERE kind=? AND ref=? AND tag=?", (kind, ref, tag)).fetchone()[0]

    def bookmark_update(self, bid: int, note: str | None = None, tag: str | None = None) -> None:
        with self.lock:
            if note is not None:
                self.db.execute("UPDATE bookmarks SET note=? WHERE id=?", (note, bid))
            if tag:
                self.db.execute("UPDATE OR REPLACE bookmarks SET tag=? WHERE id=?", (tag, bid))

    def bookmark_remove(self, bid: int) -> None:
        with self.lock:
            self.db.execute("DELETE FROM bookmarks WHERE id=?", (bid,))

    def bookmarks(self, kind: str | None = None, ref: str | None = None, full=False) -> list[dict]:
        q, a = "SELECT * FROM bookmarks WHERE 1=1", []
        if kind:
            q += " AND kind=?"; a.append(kind)
        if ref is not None:
            q += " AND ref=?"; a.append(ref)
        with self.lock:
            rows = [dict(r) for r in self.db.execute(q + " ORDER BY ts DESC", a)]
        for r in rows:
            d = json.loads(r.pop("data") or "{}")
            if full:
                r["data"] = d
            else:
                r["summary"] = d.get("summary", "")
                r["hashes"] = d.get("hashes") or {}
        return rows

    def tag_note(self, tid: int, rid: int, tag: str, note: str) -> None:
        with self.lock:
            self.db.execute("UPDATE tags SET note=? WHERE tid=? AND rid=? AND tag=?", (note, tid, rid, tag))

    def tagged(self) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT t.tid, t.rid, t.tag, t.note, t.ts, t.examiner, m.name, m.tool, m.evidence "
                                   "FROM tags t JOIN tables m ON m.id=t.tid ORDER BY t.ts DESC").fetchall()
        out = []
        for r in rows:
            row = self.row(r[0], r[1])
            out.append({"tid": r[0], "rid": r[1], "tag": r[2], "note": r[3], "ts": r[4], "examiner": r[5],
                        "artifact": r[6], "tool": r[7], "evidence": r[8],
                        "summary": " · ".join(f"{k}: {v}" for k, v in (row or {}).get("values", {}).items()
                                              if v not in (None, ""))[:300]})
        return out
