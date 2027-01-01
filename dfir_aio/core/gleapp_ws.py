"""GLEAPP workspace: GLEAPP's review functions running inside DFIR-AIO on GLEAPP's own case file.

Reads and writes <gleapp case>/case.gleapp exactly the way GLEAPP's own gallery does
(files.category / reviewed / triage / notes, file_flags, and an audit row per action), so the case
stays a valid GLEAPP case that GLEAPP itself can reopen, report on and export.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

GROUP = "COALESCE(vstack_id, stack_id, id)"
TRIAGE = {"non_pertinent": "Non-pertinent", "pertinent_other": "Pertinent - other evidence",
          "review": "Needs review", "skip": "Skipped"}
ORIGINS = {"walk": "Live (file system)", "deleted": "Deleted record", "carve": "Carved"}


def find_cases(case) -> list[dict]:
    """Completed GLEAPP cases for this DFIR-AIO case. Lists both GLEAPP runs tracked as finished
    DFIR-AIO jobs AND any completed GLEAPP case sitting in the Output folder whose job was never
    marked done (e.g. created or closed in GLEAPP's own window) — so a finished case always shows
    up here without its media being ingested into DFIR-AIO."""
    import datetime as _dt
    out, seen = [], set()
    # 1) GLEAPP runs tracked as completed DFIR-AIO jobs (richest metadata)
    for j in case.jobs(2000):
        if j["module"] != "gleapp" or j["status"] != "done":
            continue
        res = j.get("result") if isinstance(j.get("result"), dict) else {}
        g = res.get("gleapp_case") or str(Path(j["outdir"]) / "gleapp_case")
        if g in seen or not (Path(g) / "case.gleapp").exists():
            continue
        seen.add(g)
        out.append({"job": j["id"], "evidence": j["evidence"], "path": g, "title": j["title"], "ended": j["ended"]})
    # 2) Completed GLEAPP cases found directly in the Output folder (job not marked done / made in GLEAPP)
    try:
        root = Path(case.root) / "output"
        evs = [e["id"] for e in case.evidence_list()]
        if not evs and root.exists():
            evs = [p.name for p in root.iterdir() if p.is_dir()]
        for eid in evs:
            for gc in sorted((root / eid).glob("gleapp_*/gleapp_case/case.gleapp")):
                g = str(gc.parent)
                if g in seen:
                    continue
                seen.add(g)
                try:
                    ended = _dt.datetime.fromtimestamp(gc.stat().st_mtime).isoformat(timespec="seconds")
                except OSError:
                    ended = ""
                out.append({"job": None, "evidence": eid, "path": g, "from_output": True,
                            "title": "GLEAPP media triage (" + gc.parent.parent.name + ")", "ended": ended})
    except Exception:  # noqa: BLE001
        pass
    out.sort(key=lambda x: x.get("ended") or "", reverse=True)
    return out


class GCase:
    def __init__(self, root: str):
        self.root = Path(root)
        self.dbp = self.root / "case.gleapp"
        if not self.dbp.exists():
            raise FileNotFoundError(f"No GLEAPP case at {root}")
        self.con = sqlite3.connect(self.dbp, timeout=15, check_same_thread=False)
        self.con.row_factory = sqlite3.Row
        self.cols = {r[1] for r in self.con.execute("PRAGMA table_info(files)")}

    def close(self):
        self.con.close()

    def has(self, *tables) -> bool:
        return all(self.con.execute("SELECT 1 FROM sqlite_master WHERE name=?", (t,)).fetchone() for t in tables)

    # ------------------------------------------------------------------ lookups
    def categories(self) -> list[dict]:
        if not self.has("categories"):
            return [{"code": 5, "name": "Uncategorized", "color": "#8b93a3", "notable": 0}]
        return [dict(r) for r in self.con.execute(
            "SELECT code, name, color, notable, position, active FROM categories WHERE active=1 ORDER BY position, code")]

    def flags(self) -> list[dict]:
        if not self.has("flags"):
            return []
        return [dict(r) for r in self.con.execute("SELECT code, name, color FROM flags ORDER BY position, code")]

    def meta(self) -> dict:
        try:
            return {r[0]: r[1] for r in self.con.execute("SELECT key, value FROM meta")}
        except sqlite3.Error:
            return {}

    # ------------------------------------------------------------------ filtering
    def _where(self, f: dict):
        w, a = ["kind IN ('image','video')"], []
        if f.get("kind") in ("image", "video"):
            w.append("kind=?")
            a.append(f["kind"])
        if f.get("category") not in (None, "", "any"):
            if str(f["category"]) == "5":
                w.append("(category IS NULL OR category=5)")
            else:
                w.append("category=?")
                a.append(int(f["category"]))
        if f.get("hits"):
            w.append("hashset_hit IS NOT NULL AND hashset_hit != ''")
        if f.get("gps"):
            w.append("gps_lat IS NOT NULL AND gps_lon IS NOT NULL")
        if f.get("faces") and "faces" in self.cols:
            w.append("faces > 0")
        if f.get("reviewed") == "yes":
            w.append("reviewed=1")
        elif f.get("reviewed") == "no":
            w.append("COALESCE(reviewed,0)=0")
        if f.get("triage"):
            w.append("triage=?")
            a.append(f["triage"])
        if f.get("origin") and "origin" in self.cols:
            w.append("COALESCE(origin,'walk')=?")
            a.append(f["origin"])
        if f.get("dups"):
            w.append(f"{GROUP} IN (SELECT {GROUP} FROM files GROUP BY {GROUP} HAVING COUNT(*) > 1)")
        if f.get("errors"):
            w.append("error IS NOT NULL AND error != ''")
        if f.get("flag") and self.has("file_flags"):
            w.append("id IN (SELECT file_id FROM file_flags WHERE flag_code=?)")
            a.append(int(f["flag"]))
        if f.get("q"):
            q = f"%{f['q']}%"
            parts = ["COALESCE(orig_path, rel_path, path) LIKE ?", "COALESCE(camera,'') LIKE ?",
                     "COALESCE(notes,'') LIKE ?", "COALESCE(md5,'') LIKE ?", "COALESCE(sha256,'') LIKE ?"]
            w.append("(" + " OR ".join(parts) + ")")
            a += [q] * len(parts)
        if f.get("ids"):
            ids = [int(x) for x in f["ids"]][:5000]
            w.append(f"id IN ({','.join(str(i) for i in ids)})")
        return " AND ".join(w), a

    SORTS = {"captured": "COALESCE(created_dt, '') DESC, id", "size": "size DESC, id", "path": "COALESCE(orig_path, rel_path, path), id",
             "category": "COALESCE(category,5), id", "modified": "COALESCE(mtime,0) DESC, id", "id": "id"}

    def items(self, f: dict, offset=0, limit=120) -> dict:
        where, args = self._where(f)
        collapse = bool(f.get("collapse"))
        order = self.SORTS.get(f.get("sort") or "id", "id")
        if collapse:
            base = (f"SELECT *, COUNT(*) OVER (PARTITION BY {GROUP}) AS group_size, "
                    f"ROW_NUMBER() OVER (PARTITION BY {GROUP} ORDER BY id) AS rn FROM files WHERE {where}")
            q = f"SELECT * FROM ({base}) WHERE rn=1"
        else:
            q = (f"SELECT *, (SELECT COUNT(*) FROM files f2 WHERE COALESCE(f2.vstack_id, f2.stack_id, f2.id) = "
                 f"COALESCE(files.vstack_id, files.stack_id, files.id)) AS group_size FROM files WHERE {where}")
        total = self.con.execute(f"SELECT COUNT(*) FROM ({q})", args).fetchone()[0]
        rows = self.con.execute(f"{q} ORDER BY {order} LIMIT ? OFFSET ?", (*args, int(limit), int(offset))).fetchall()
        flags = self._flags_for([r["id"] for r in rows])
        return {"total": total, "items": [self._item(r, flags.get(r["id"], [])) for r in rows]}

    def _flags_for(self, ids):
        if not ids or not self.has("file_flags"):
            return {}
        out: dict = {}
        for r in self.con.execute(f"SELECT file_id, flag_code FROM file_flags WHERE file_id IN ({','.join(map(str, ids))})"):
            out.setdefault(r[0], []).append(r[1])
        return out

    def _item(self, r, flags=()) -> dict:
        d = dict(r)
        keep = ("id", "path", "rel_path", "orig_path", "kind", "ext", "size", "width", "height", "duration", "created_dt",
                "camera", "gps_lat", "gps_lon", "faces", "category", "triage", "reviewed", "reviewed_by", "notes",
                "hashset_hit", "hashset_kind", "hashset_cat", "md5", "sha1", "sha256", "phash", "stack_id", "vstack_id",
                "cluster_id", "thumb", "error", "origin", "mtime", "ctime", "atime", "group_size", "skin_ratio", "source")
        out = {k: d.get(k) for k in keep if k in d}
        out["name"] = Path(d.get("orig_path") or d.get("rel_path") or d.get("path") or "").name
        out["flags"] = list(flags)
        return out

    def facets(self) -> dict:
        c = self.con
        base = "FROM files WHERE kind IN ('image','video')"
        res = {
            "total": c.execute(f"SELECT COUNT(*) {base}").fetchone()[0],
            "kinds": dict(c.execute(f"SELECT kind, COUNT(*) {base} GROUP BY kind").fetchall()),
            "categories": {str(k if k is not None else 5): n for k, n in
                           c.execute(f"SELECT COALESCE(category,5), COUNT(*) {base} GROUP BY COALESCE(category,5)")},
            "hits": c.execute(f"SELECT COUNT(*) {base} AND hashset_hit IS NOT NULL AND hashset_hit != ''").fetchone()[0],
            "gps": c.execute(f"SELECT COUNT(*) {base} AND gps_lat IS NOT NULL").fetchone()[0],
            "reviewed": c.execute(f"SELECT COUNT(*) {base} AND reviewed=1").fetchone()[0],
            "dup_groups": c.execute(f"SELECT COUNT(*) FROM (SELECT {GROUP} g {base} GROUP BY g HAVING COUNT(*)>1)").fetchone()[0],
            "dup_files": c.execute(f"SELECT COALESCE(SUM(n),0) FROM (SELECT COUNT(*) n {base} GROUP BY {GROUP} HAVING COUNT(*)>1)").fetchone()[0],
            "errors": c.execute(f"SELECT COUNT(*) {base} AND error IS NOT NULL AND error != ''").fetchone()[0],
            "triage": dict(c.execute(f"SELECT triage, COUNT(*) {base} AND triage IS NOT NULL GROUP BY triage").fetchall()),
        }
        if "faces" in self.cols:
            res["faces"] = c.execute(f"SELECT COUNT(*) {base} AND faces > 0").fetchone()[0]
        if "origin" in self.cols:
            res["origins"] = dict(c.execute(f"SELECT COALESCE(origin,'walk'), COUNT(*) {base} GROUP BY 1").fetchall())
        if self.has("hashsets"):
            res["hashsets"] = [dict(r) for r in c.execute("SELECT id, name, kind, count FROM hashsets")]
        return res

    # ------------------------------------------------------------------ detail
    def detail(self, fid: int) -> dict:
        r = self.con.execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
        if not r:
            raise KeyError(fid)
        d = self._item(r, self._flags_for([fid]).get(fid, []))
        d["raw"] = {k: r[k] for k in r.keys() if k not in ("member_node",) and r[k] not in (None, "")}
        for k in ("hashset_vic", "hashset_sources", "alt_paths", "recorded_times", "vic_flags", "vic_tags"):
            if d["raw"].get(k):
                try:
                    d["raw"][k] = json.loads(d["raw"][k])
                except (TypeError, ValueError):
                    pass
        g = self.con.execute(f"SELECT {GROUP} FROM files WHERE id=?", (fid,)).fetchone()[0]
        d["group"] = [self._item(x) for x in self.con.execute(
            f"SELECT * FROM files WHERE {GROUP}=? ORDER BY id LIMIT 200", (g,))]
        d["keyframes"] = [dict(x) for x in self.con.execute(
            "SELECT id, ts, thumb FROM keyframes WHERE file_id=? ORDER BY ts", (fid,))] if self.has("keyframes") else []
        d["face_boxes"] = [dict(x) for x in self.con.execute(
            "SELECT x, y, w, h, score FROM faces WHERE file_id=?", (fid,))] if self.has("faces") else []
        return d

    def similar(self, fid: int, threshold=12, limit=120) -> list[dict]:
        r = self.con.execute("SELECT phash FROM files WHERE id=?", (fid,)).fetchone()
        if not r or not r[0]:
            return []
        try:
            target = int(r[0], 16)
        except ValueError:
            return []
        scored = []
        for x in self.con.execute("SELECT id, phash FROM files WHERE phash IS NOT NULL AND phash != '' AND id != ? "
                                  "AND kind IN ('image','video')", (fid,)):
            try:
                dist = bin(int(x[1], 16) ^ target).count("1")
            except ValueError:
                continue
            if dist <= threshold:
                scored.append((dist, x[0]))
        scored.sort()
        scored = scored[:limit]
        if not scored:
            return []
        rows = {x["id"]: x for x in self.con.execute(
            f"SELECT * FROM files WHERE id IN ({','.join(str(i) for _, i in scored)})")}
        return [{**self._item(rows[i]), "distance": dist} for dist, i in scored if i in rows]

    # ------------------------------------------------------------------ examiner actions (as GLEAPP does them)
    def _expand(self, ids, with_group):
        ids = sorted({int(i) for i in ids})
        if with_group and ids:
            found = set()
            for i in range(0, len(ids), 500):
                chunk = ids[i:i + 500]
                found.update(r[0] for r in self.con.execute(
                    f"SELECT id FROM files WHERE {GROUP} IN (SELECT {GROUP} FROM files WHERE id IN "
                    f"({','.join('?' * len(chunk))}))", chunk))
            ids = sorted(found | set(ids))
        return ids

    def _audit(self, actor, action, detail):
        if self.has("audit"):
            self.con.execute("INSERT INTO audit(ts, actor, action, detail) VALUES(?,?,?,?)",
                             (time.time(), actor, action, json.dumps(detail)))

    def set_category(self, ids, cat: int, actor: str, with_group=True) -> int:
        ids = self._expand(ids, with_group)
        with self.con:
            self.con.executemany("UPDATE files SET category=? WHERE id=?", [(int(cat), i) for i in ids])
            label = next((c["name"] for c in self.categories() if c["code"] == int(cat)), f"Category {cat}")
            self._audit(actor, "categorize", {"category": int(cat), "label": label, "count": len(ids), "ids": ids,
                                              "via": "DFIR-AIO"})
        return len(ids)

    def set_reviewed(self, ids, val: bool, actor: str) -> int:
        ids = [int(i) for i in ids]
        with self.con:
            self.con.executemany("UPDATE files SET reviewed=?, reviewed_at=?, reviewed_by=? WHERE id=?",
                                 [(1 if val else 0, time.time() if val else None, actor if val else None, i) for i in ids])
            self._audit(actor, "review", {"reviewed": bool(val), "count": len(ids), "ids": ids, "via": "DFIR-AIO"})
        return len(ids)

    def set_triage(self, ids, triage: str | None, actor: str) -> int:
        ids = [int(i) for i in ids]
        with self.con:
            self.con.executemany("UPDATE files SET triage=? WHERE id=?", [(triage or None, i) for i in ids])
            self._audit(actor, "triage", {"triage": triage, "count": len(ids), "ids": ids, "via": "DFIR-AIO"})
        return len(ids)

    def set_notes(self, fid: int, notes: str, actor: str) -> None:
        with self.con:
            self.con.execute("UPDATE files SET notes=? WHERE id=?", (notes, int(fid)))
            self._audit(actor, "notes", {"id": int(fid), "via": "DFIR-AIO"})

    def set_flag(self, ids, code: int, on: bool, actor: str) -> int:
        if not self.has("file_flags"):
            raise RuntimeError("This GLEAPP case has no flags table (older GLEAPP version).")
        ids = [int(i) for i in ids]
        with self.con:
            if on:
                self.con.executemany("INSERT OR IGNORE INTO file_flags(file_id, flag_code) VALUES(?,?)",
                                     [(i, int(code)) for i in ids])
            else:
                self.con.executemany("DELETE FROM file_flags WHERE file_id=? AND flag_code=?", [(i, int(code)) for i in ids])
            self._audit(actor, "flag" if on else "unflag", {"flag": int(code), "count": len(ids), "ids": ids,
                                                             "via": "DFIR-AIO"})
        return len(ids)

    def add_flag(self, name: str, color: str, actor: str) -> int:
        with self.con:
            code = (self.con.execute("SELECT COALESCE(MAX(code),0)+1 FROM flags").fetchone()[0])
            self.con.execute("INSERT INTO flags(code, name, color, position) VALUES(?,?,?,?)", (code, name, color, code))
            self._audit(actor, "add_flag", {"code": code, "name": name, "via": "DFIR-AIO"})
        return code

    def audit_log(self, limit=200) -> list[dict]:
        if not self.has("audit"):
            return []
        return [dict(r) for r in self.con.execute("SELECT ts, actor, action, detail FROM audit ORDER BY id DESC LIMIT ?",
                                                  (limit,))]

    def geo(self, limit=5000) -> list[dict]:
        return [dict(r) for r in self.con.execute(
            "SELECT id, gps_lat AS lat, gps_lon AS lon, created_dt, COALESCE(orig_path, rel_path, path) AS path "
            "FROM files WHERE gps_lat IS NOT NULL AND gps_lon IS NOT NULL LIMIT ?", (limit,))]

    def sources(self) -> list[dict]:
        m = self.meta()
        out = []
        for k, v in m.items():
            if k.startswith("archive:") and k.endswith(":path"):
                out.append({"name": k.split(":")[1], "path": v, "mode": m.get(f"archive:{k.split(':')[1]}:mode", "")})
        srcs = [r[0] for r in self.con.execute("SELECT DISTINCT source FROM files WHERE source IS NOT NULL")]
        return out or [{"name": s, "path": "", "mode": ""} for s in srcs]
