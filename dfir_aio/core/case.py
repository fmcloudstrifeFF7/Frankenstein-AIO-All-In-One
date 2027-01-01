"""Case storage: evidence register, jobs, and a tamper-evident chain-of-custody log.

Layout of a case folder:
    <case>/case.db            SQLite: case info, evidence, jobs, custody
    <case>/custody_log.txt    human-readable mirror of the custody log
    <case>/acquisitions/      images/backups acquired from devices
    <case>/output/<EID>/...   tool output, one folder per module run
    <case>/exports/           reports
    <case>/cache/             thumbnails, extracted temp files
Evidence is referenced in place and never written to.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import sqlite3
import threading
from pathlib import Path

from .config import APP_VERSION, settings, journal_mode_for

SCHEMA = """
CREATE TABLE IF NOT EXISTS info (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY, name TEXT, path TEXT, type TEXT, kind TEXT,
    size INTEGER, added TEXT, source TEXT, parent TEXT, notes TEXT,
    md5 TEXT, sha1 TEXT, sha256 TEXT, hash_status TEXT, details TEXT
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, module TEXT, evidence TEXT,
    status TEXT, created TEXT, started TEXT, ended TEXT, outdir TEXT, log TEXT,
    options TEXT, result TEXT
);
CREATE TABLE IF NOT EXISTS custody (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, examiner TEXT, action TEXT,
    detail TEXT, prev_hash TEXT, hash TEXT
);
"""


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def safe_name(s: str) -> str:
    s = re.sub(r"[^\w\-. ]+", "_", s).strip(" .")
    return s[:80] or "case"


class Case:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.db_path = self.root / "case.db"
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.db_path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute(f"PRAGMA journal_mode={journal_mode_for(self.db_path)}")
        self._db.executescript(SCHEMA)
        for sub in ("acquisitions", "output", "exports", "cache"):
            (self.root / sub).mkdir(parents=True, exist_ok=True)
        self._store = None

    @property
    def store(self):
        """The case's unified artifact database (created on first use)."""
        if self._store is None:
            from .artifacts import ArtifactStore
            self._store = ArtifactStore(self.root / "artifacts.db")
        return self._store

    # ---------- lifecycle ----------
    @classmethod
    def create(cls, parent: Path, name: str, number: str, examiner: str, description: str, agency: str = "") -> "Case":
        root = Path(parent) / safe_name(name or number)
        if (root / "case.db").exists():
            raise FileExistsError(f"A case already exists at {root}")
        root.mkdir(parents=True, exist_ok=True)
        c = cls(root)
        c.set_info(name=name, number=number, examiner=examiner, description=description,
                   agency=agency, created=now_iso(), app_version=APP_VERSION)
        c.log("CASE CREATED", f"{name} #{number} by {examiner}")
        return c

    @classmethod
    def open(cls, root: Path) -> "Case":
        root = Path(root)
        if root.name == "case.db":
            root = root.parent
        if not (root / "case.db").exists():
            raise FileNotFoundError(f"No case.db in {root}")
        c = cls(root)
        c.log("CASE OPENED", str(root))
        return c

    def close(self) -> None:
        with self._lock:
            if self._store is not None:
                self._store.close()
            self._db.close()

    # ---------- info ----------
    def set_info(self, **kw) -> None:
        with self._lock:
            for k, v in kw.items():
                self._db.execute("INSERT OR REPLACE INTO info(key,value) VALUES(?,?)", (k, str(v)))

    def info(self) -> dict:
        with self._lock:
            d = {r["key"]: r["value"] for r in self._db.execute("SELECT key,value FROM info")}
        d["path"] = str(self.root)
        return d

    @property
    def examiner(self) -> str:
        return self.info().get("examiner") or settings.get("examiner") or "examiner"

    # ---------- custody ----------
    def log(self, action: str, detail: str = "") -> dict:
        """Append to the custody log. Each entry's hash covers the previous one,
        so editing or deleting any earlier entry breaks the chain."""
        with self._lock:
            row = self._db.execute("SELECT hash FROM custody ORDER BY id DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else "0" * 64
            ts = now_iso()
            ex = self._examiner_raw()
            h = hashlib.sha256(f"{prev}|{ts}|{ex}|{action}|{detail}".encode("utf-8")).hexdigest()
            self._db.execute("INSERT INTO custody(ts,examiner,action,detail,prev_hash,hash) VALUES(?,?,?,?,?,?)",
                             (ts, ex, action, detail, prev, h))
            try:
                with open(self.root / "custody_log.txt", "a", encoding="utf-8") as f:
                    f.write(f"{ts}\t{ex}\t{action}\t{detail}\t{h}\n")
            except OSError:
                pass
            return {"ts": ts, "examiner": ex, "action": action, "detail": detail, "hash": h}

    def _examiner_raw(self) -> str:
        r = self._db.execute("SELECT value FROM info WHERE key='examiner'").fetchone()
        return (r["value"] if r else "") or settings.get("examiner") or "examiner"

    def custody(self, limit: int = 500) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM custody ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def verify_custody(self) -> tuple[bool, int | None]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM custody ORDER BY id").fetchall()
        prev = "0" * 64
        for r in rows:
            h = hashlib.sha256(f"{prev}|{r['ts']}|{r['examiner']}|{r['action']}|{r['detail']}".encode("utf-8")).hexdigest()
            if r["prev_hash"] != prev or r["hash"] != h:
                return False, r["id"]
            prev = h
        return True, None

    # ---------- evidence ----------
    def next_evidence_id(self) -> str:
        with self._lock:
            n = self._db.execute("SELECT COUNT(*) AS n FROM evidence").fetchone()["n"]
        return f"E{n + 1:03d}"

    def add_evidence(self, path: str, etype: str, kind: str, name: str = "", source: str = "ingested",
                     parent: str | None = None, size: int = 0, details: dict | None = None, notes: str = "") -> dict:
        with self._lock:
            for r in self._db.execute("SELECT id FROM evidence WHERE path=?", (path,)):
                raise ValueError(f"This path is already registered as {r['id']}")
            eid = self.next_evidence_id()
            self._db.execute(
                "INSERT INTO evidence(id,name,path,type,kind,size,added,source,parent,notes,hash_status,details)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (eid, name or Path(path).name, path, etype, kind, size, now_iso(), source, parent, notes,
                 "pending", json.dumps(details or {})))
        self.log("EVIDENCE ADDED", f"{eid} [{etype}] {path}")
        return self.evidence(eid)

    def evidence(self, eid: str) -> dict | None:
        with self._lock:
            r = self._db.execute("SELECT * FROM evidence WHERE id=?", (eid,)).fetchone()
        if not r:
            return None
        d = dict(r)
        d["details"] = json.loads(d.get("details") or "{}")
        return d

    def evidence_list(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM evidence ORDER BY id").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["details"] = json.loads(d.get("details") or "{}")
            out.append(d)
        return out

    def update_evidence(self, eid: str, **kw) -> None:
        allowed = {"name", "type", "notes", "md5", "sha1", "sha256", "hash_status", "size", "details", "kind"}
        sets, vals = [], []
        for k, v in kw.items():
            if k in allowed:
                sets.append(f"{k}=?")
                vals.append(json.dumps(v) if k == "details" else v)
        if not sets:
            return
        with self._lock:
            self._db.execute(f"UPDATE evidence SET {','.join(sets)} WHERE id=?", (*vals, eid))

    def output_dir(self, eid: str, module: str) -> Path:
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        d = self.root / "output" / eid / f"{module}_{stamp}"
        d.mkdir(parents=True, exist_ok=True)
        return d

    # ---------- jobs ----------
    def add_job(self, title: str, module: str, evidence: str | None, outdir: str, log: str, options: dict) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO jobs(title,module,evidence,status,created,outdir,log,options) VALUES(?,?,?,?,?,?,?,?)",
                (title, module, evidence, "queued", now_iso(), outdir, log, json.dumps(options)))
            return cur.lastrowid

    def update_job(self, jid: int, **kw) -> None:
        sets = ",".join(f"{k}=?" for k in kw)
        vals = [json.dumps(v) if k == "result" and not isinstance(v, str) else v for k, v in kw.items()]
        with self._lock:
            self._db.execute(f"UPDATE jobs SET {sets} WHERE id=?", (*vals, jid))

    def jobs(self, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            for k in ("options", "result"):
                try:
                    d[k] = json.loads(d[k]) if d[k] else {}
                except Exception:
                    pass
            out.append(d)
        return out

    def job(self, jid: int) -> dict | None:
        with self._lock:
            r = self._db.execute("SELECT * FROM jobs WHERE id=?", (jid,)).fetchone()
        if not r:
            return None
        d = dict(r)
        for k in ("options", "result"):
            try:
                d[k] = json.loads(d[k]) if d[k] else {}
            except Exception:
                pass
        return d

    def mark_interrupted_jobs(self) -> None:
        with self._lock:
            self._db.execute("UPDATE jobs SET status='interrupted' WHERE status IN ('queued','running')")

    def contains(self, p: Path) -> bool:
        try:
            Path(p).resolve().relative_to(self.root.resolve())
            return True
        except ValueError:
            return False
