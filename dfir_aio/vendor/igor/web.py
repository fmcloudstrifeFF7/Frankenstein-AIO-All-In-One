"""Igor interactive examiner workbench — a local, read-only web application.

Launch:  python -m igor web <extraction> [-p 8731] [--platform ios|android]

Pure stdlib (http.server). Serves a single-page examiner UI with:
  - Device dashboard + keychain/keystore
  - App / artifact tree with detail viewers (SQLite, plist, JSON, XML, text)
  - Conversation view (auto-detected message/chat/SMS tables rendered as threads)
  - SQL workbench (read-only queries against any discovered SQLite DB)
  - Media gallery (images inline; videos opened in VLC) with ExifTool metadata
External tools ExifTool and VLC are auto-located and used if present (see tools_ext).
"""
from __future__ import annotations

import html
import json
import mimetypes
import os
import re
import socket
import sqlite3
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import engine, metadata, tools_ext

# ---------------------------------------------------------------- heuristics
_TEXT_COLS = ("text", "body", "message", "content", "msg", "snippet", "caption",
              "comment", "ztext", "ztextcontent", "message_text", "data", "value")
_TIME_COLS = ("date", "time", "timestamp", "created", "sent", "received", "ts",
              " zdate", "zcreated", "server_timestamp", "modified", "when")
_SENDER_COLS = ("sender", "from", "author", "handle", "address", "phone", "user",
                "account", "number", "from_jid", "author_id", "sender_id", "zsender",
                "sender_name", "display_name", "participant", "contact")
_THREAD_COLS = ("thread", "chat", "conversation", "room", "group", "session",
                "dialog", "chat_id", "thread_id", "conversation_id", "chat_guid",
                "chat_identifier", "zchat", "group_id", "jid")
_FROMME_COLS = ("is_from_me", "isfromme", "fromme", "direction", "outgoing",
                "is_sent", "type", "msg_box", "zissent", "sent_by_me")

MEDIA_IMG = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".tif", ".tiff",
             ".heic", ".heif", ".dng", ".cr2", ".nef", ".arw"}
MEDIA_VID = {".mov", ".mp4", ".m4v", ".3gp", ".avi", ".mkv", ".webm", ".hevc"}
MEDIA_AUD = {".m4a", ".mp3", ".wav", ".ogg", ".amr", ".caf", ".aac", ".opus"}
BROWSER_IMG = {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"}


def _pick(cols, cands):
    low = {c.lower(): c for c in cols}
    for cand in cands:
        for lc, orig in low.items():
            if lc == cand:
                return orig
    for cand in cands:
        for lc, orig in low.items():
            if cand in lc:
                return orig
    return None


def detect_convo_sources(result):
    """Find message-like tables across all discovered SQLite artifacts."""
    out = []
    seen = set()
    for app in result.get("apps", []):
        for art in app.get("artifacts", []):
            sq = art.get("sqlite")
            if not sq or "tables" not in sq:
                continue
            fp = art.get("file")
            if not fp:
                continue
            for t in sq["tables"]:
                cols = t.get("columns") or []
                if not cols or t.get("rows", 0) in (0, None):
                    continue
                textc = _pick(cols, _TEXT_COLS)
                timec = _pick(cols, _TIME_COLS)
                if not textc:
                    continue
                key = (fp, t["name"])
                if key in seen:
                    continue
                seen.add(key)
                out.append({
                    "app": app["name"], "app_id": app["id"], "guid": app.get("guid"),
                    "file": fp, "rel": art.get("rel"), "table": t["name"],
                    "rows": t.get("rows"), "text": textc, "time": timec,
                    "sender": _pick(cols, _SENDER_COLS), "thread": _pick(cols, _THREAD_COLS),
                    "fromme": _pick(cols, _FROMME_COLS), "columns": cols,
                })
    return out


def _conn_ro(fp):
    return sqlite3.connect(f"file:{Path(fp).as_posix()}?mode=ro&immutable=1", uri=True)


def _fmt_time(v):
    if v is None or v == "":
        return ""
    try:
        n = float(v)
    except (TypeError, ValueError):
        return str(v)
    # Heuristics for common epoch encodings
    import datetime as _dt
    for div, base in ((1e9, 978307200), (1e6, 978307200), (1, 978307200)):  # Apple Cocoa (2001)
        pass
    try:
        if n > 1e17:   # ns
            n = n / 1e9
        elif n > 1e14:  # µs
            n = n / 1e6
        elif n > 1e12:  # ms
            n = n / 1e3
        if 9.7e8 < n < 2e9:            # unix seconds
            return _dt.datetime.utcfromtimestamp(n).strftime("%Y-%m-%d %H:%M:%S")
        if 0 < n < 8e8:                # Apple Cocoa seconds since 2001
            return _dt.datetime.utcfromtimestamp(n + 978307200).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        pass
    return str(v)


def build_conversation(fp, table, limit=5000):
    src = None
    # re-derive column roles from live schema
    con = _conn_ro(fp)
    con.row_factory = sqlite3.Row
    cols = [c[1] for c in con.execute(f'PRAGMA table_info("{table}")')]
    textc = _pick(cols, _TEXT_COLS)
    timec = _pick(cols, _TIME_COLS)
    senderc = _pick(cols, _SENDER_COLS)
    threadc = _pick(cols, _THREAD_COLS)
    frommec = _pick(cols, _FROMME_COLS)
    order = f' ORDER BY "{timec}"' if timec else ""
    rows = con.execute(f'SELECT * FROM "{table}"{order} LIMIT {limit}').fetchall()
    con.close()
    threads = {}
    for r in rows:
        d = dict(r)
        body = d.get(textc)
        if isinstance(body, bytes):
            body = body.decode("utf-8", "replace")
        if body is None or str(body).strip() == "":
            continue
        tkey = str(d.get(threadc)) if threadc else "(conversation)"
        fm = d.get(frommec)
        is_me = None
        if fm is not None:
            s = str(fm).lower()
            is_me = s in ("1", "true", "2", "sent", "outgoing", "yes")  # type/msg_box: 2 often sent
        threads.setdefault(tkey, []).append({
            "text": str(body),
            "time": _fmt_time(d.get(timec)) if timec else "",
            "sender": str(d.get(senderc)) if senderc and d.get(senderc) is not None else "",
            "me": is_me,
        })
    return {"table": table, "roles": {"text": textc, "time": timec, "sender": senderc,
            "thread": threadc, "fromme": frommec},
            "threads": [{"id": k, "count": len(v), "messages": v} for k, v in threads.items()]}


# ---------------------------------------------------------------- media index
def index_media(result):
    items = []
    seen = set()
    for app in result.get("apps", []):
        for art in app.get("artifacts", []):
            fp = art.get("file")
            if not fp or fp in seen:
                continue
            ext = os.path.splitext(fp)[1].lower()
            if ext in MEDIA_IMG:
                kind = "image"
            elif ext in MEDIA_VID:
                kind = "video"
            elif ext in MEDIA_AUD:
                kind = "audio"
            else:
                continue
            seen.add(fp)
            items.append({"app": app["name"], "guid": app.get("guid"), "file": fp,
                          "rel": art.get("rel"), "name": os.path.basename(fp),
                          "kind": kind, "ext": ext, "size": art.get("size"),
                          "browser": ext in BROWSER_IMG})
    return items


def index_sqlite(result):
    dbs = []
    seen = set()
    for app in result.get("apps", []):
        for art in app.get("artifacts", []):
            sq = art.get("sqlite")
            fp = art.get("file")
            if not sq or "tables" not in sq or not fp or fp in seen:
                continue
            seen.add(fp)
            dbs.append({"app": app["name"], "guid": app.get("guid"), "file": fp,
                        "rel": art.get("rel"), "name": os.path.basename(fp),
                        "tables": [{"name": t["name"], "rows": t.get("rows"),
                                    "columns": t.get("columns", [])} for t in sq["tables"]
                                   if "columns" in t]})
    return dbs


# ---------------------------------------------------------------- server
class _Ctx:
    """Holds the current scan. Reloadable in place so request handlers keep one reference."""
    def __init__(self, result=None, root=None, platform=None):
        self.empty = True
        self.result = {"apps": []}
        self.root = Path(".").resolve()
        self.roots = [self.root]
        self.platform = platform or "?"
        self.convos = []; self.media = []; self.dbs = []; self.allowed = set()
        self.messaging = []
        self.source = ""
        if result is not None:
            self.load(result, root, platform)

    def load(self, result, root, platform):
        self.result = result
        self.platform = platform or result.get("platform") or "?"
        self.source = result.get("input") or str(root)
        self.convos = detect_convo_sources(result)
        self.media = index_media(result)
        self.dbs = index_sqlite(result)
        self.allowed = {str(Path(x["file"]).resolve()) for x in self.media}
        self.allowed |= {str(Path(x["file"]).resolve()) for x in self.dbs}
        self.roots = set()
        for app in result.get("apps", []):
            for art in app.get("artifacts", []):
                if art.get("file"):
                    rp = Path(art["file"]).resolve()
                    self.allowed.add(str(rp))
                    # allow the temp extraction root(s) so media/preview/meta can read siblings
        # containment roots: the resolved common parents of extracted files + the source root
        try:
            self.root = Path(root).resolve() if root else self.root
        except OSError:
            pass
        self.roots = {self.root}
        for a in self.allowed:
            try:
                self.roots.add(Path(a).parent)
            except OSError:
                pass
        # ---- messaging apps: build conversations now, cache threads ----
        self.messaging = []
        from . import messaging as _mm
        for a in result.get("messaging", []):
            merged = {}
            for s in a.get("sources", []):
                try:
                    b = _mm.build(a, s["file"])
                except Exception as e:  # noqa: BLE001
                    b = {"threads": [], "error": str(e)}
                for t in b.get("threads", []):
                    merged.setdefault(t["id"], []).extend(t["messages"])
            threads = [{"id": k, "count": len(v), "messages": v} for k, v in merged.items()]
            threads.sort(key=lambda t: -t["count"])
            self.messaging.append({
                "key": a["key"], "name": a["name"], "icon": a["icon"], "color": a["color"],
                "platform": a.get("platform"), "package": a.get("package", ""),
                "sources": [{"db": s["db"], "source_path": s["source_path"]} for s in a.get("sources", [])],
                "count": sum(t["count"] for t in threads), "chats": len(threads), "threads": threads})
        self.messaging.sort(key=lambda m: -m["count"])
        self.empty = False

    def ok_path(self, p):
        try:
            rp = str(Path(p).resolve())
        except OSError:
            return False
        if rp in self.allowed:
            return True
        for base in self.roots:
            try:
                if os.path.commonpath([rp, str(base)]) == str(base):
                    return True
            except ValueError:
                continue
        return False


def make_handler(ctx: _Ctx):
    class H(BaseHTTPRequestHandler):
        server_version = "Igor/1.8"

        def log_message(self, *a):  # quiet
            pass

        def _send(self, code, body, ctype="application/json", extra=None):
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode("utf-8")
            elif isinstance(body, str):
                body = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def _file(self, p):
            if not ctx.ok_path(p) or not os.path.isfile(p):
                return self._send(403, {"error": "forbidden"})
            ctype = mimetypes.guess_type(p)[0] or "application/octet-stream"
            ext = os.path.splitext(p)[1].lower()
            if ext in (".heic", ".heif"):
                ctype = "image/heic"
            try:
                data = Path(p).read_bytes()
            except OSError as e:
                return self._send(500, {"error": str(e)})
            self._send(200, data, ctype)

        def do_POST(self):
            u = urlparse(self.path)
            ln = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(ln) if ln else b"{}"
            try:
                payload = json.loads(raw or b"{}")
            except ValueError:
                payload = {}
            if u.path == "/api/sql":
                return self._sql(payload)
            if u.path == "/api/scan":
                return self._rescan(payload)
            self._send(404, {"error": "not found"})

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            p = u.path
            if p == "/" or p == "/index.html":
                return self._send(200, INDEX_HTML, "text/html; charset=utf-8")
            if p == "/api/overview":
                return self._overview()
            if p == "/api/app":
                return self._app(q)
            if p == "/api/artifact":
                return self._artifact(q)
            if p == "/api/messaging":
                return self._send(200, {"apps": [{k: m[k] for k in ("key", "name", "icon", "color",
                                        "platform", "package", "sources", "count", "chats")}
                                        for m in ctx.messaging]})
            if p == "/api/chat":
                key = (q.get("key") or [""])[0]
                for m in ctx.messaging:
                    if m["key"] == key:
                        return self._send(200, {"name": m["name"], "icon": m["icon"], "color": m["color"],
                                                "sources": m["sources"], "threads": m["threads"]})
                return self._send(404, {"error": "app not found"})
            if p == "/api/convos":
                return self._send(200, {"sources": [{k: v for k, v in c.items() if k != "columns"}
                                                     for c in ctx.convos]})
            if p == "/api/conversation":
                return self._conversation(q)
            if p == "/api/dbs":
                return self._send(200, {"dbs": ctx.dbs, "has_exif": bool(tools_ext.exiftool_path()),
                                        "has_vlc": bool(tools_ext.vlc_path())})
            if p == "/api/media":
                return self._send(200, {"items": ctx.media,
                                        "has_exif": bool(tools_ext.exiftool_path()),
                                        "has_vlc": bool(tools_ext.vlc_path())})
            if p == "/api/file":
                return self._file((q.get("path") or [""])[0])
            if p == "/api/preview":
                return self._preview((q.get("path") or [""])[0])
            if p == "/api/meta":
                return self._meta((q.get("path") or [""])[0])
            if p == "/api/exif":
                return self._exif((q.get("path") or [""])[0])
            if p == "/api/viewer":
                return self._viewer(q)
            if p == "/api/vlc":
                return self._vlc((q.get("path") or [""])[0])
            if p == "/api/browse":
                return self._browse(q)
            self._send(404, {"error": "not found"})

        def _browse(self, q):
            import string
            path = (q.get("path") or [""])[0]
            try:
                if not path:
                    if os.name == "nt":
                        drives = [{"name": f"{d}:\\", "path": f"{d}:\\", "dir": True}
                                  for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
                        return self._send(200, {"cwd": "", "parent": None, "drives": True, "entries": drives})
                    path = os.path.expanduser("~")
                path = os.path.abspath(path)
                entries = []
                try:
                    names = sorted(os.listdir(path), key=str.lower)
                except PermissionError:
                    return self._send(200, {"cwd": path, "parent": os.path.dirname(path) or "", "entries": [],
                                            "note": "Permission denied"})
                for name in names:
                    if name.startswith(".") and os.name != "nt":
                        continue
                    fp = os.path.join(path, name)
                    try:
                        isdir = os.path.isdir(fp)
                        sz = (os.path.getsize(fp) if not isdir else None)
                    except OSError:
                        continue
                    ext = os.path.splitext(name)[1].lower()
                    entries.append({"name": name, "path": fp, "dir": isdir, "size": sz,
                                    "archive": ext in (".zip", ".tar", ".gz", ".tgz"),
                                    "ext": ext})
                entries.sort(key=lambda e: (not e["dir"], e["name"].lower()))
                if os.name == "nt" and len(path) <= 3:
                    parent = ""          # at a drive root → back to the drive list
                else:
                    parent = os.path.dirname(path.rstrip("\\/")) or ("" if os.name == "nt" else "/")
                return self._send(200, {"cwd": path, "parent": parent, "entries": entries})
            except OSError as e:
                return self._send(400, {"error": str(e)})

        # ---- endpoints
        def _rescan(self, payload):
            path = (payload.get("path") or "").strip().strip('"')
            plat = payload.get("platform") or None
            aux = (payload.get("aux") or "").strip().strip('"') or None
            if plat not in ("ios", "android", None, ""):
                plat = None
            if not path:
                return self._send(400, {"error": "No path given."})
            if not os.path.exists(path):
                return self._send(400, {"error": f"Path not found on this machine:\n{path}\n\nCheck the path and try again (you can paste a folder, .zip or .tar)."})
            if aux and not os.path.exists(aux):
                return self._send(400, {"error": f"Keychain/keystore file not found:\n{aux}"})
            log = []
            try:
                res = engine.scan(path, plat or None, None, 1000, 50, False,
                                  progress=lambda m: log.append(str(m)), aux=aux)
                ctx.load(res, res.get("root") or path, res.get("platform"))
                return self._send(200, {"ok": True, "log": log,
                                        "counts": {"apps": len([a for a in res["apps"] if a.get("artifact_count")]),
                                                   "artifacts": sum(a.get("artifact_count", 0) for a in res["apps"])}})
            except Exception as e:  # noqa: BLE001
                import traceback
                return self._send(200, {"error": f"{type(e).__name__}: {e}", "log": log,
                                        "trace": traceback.format_exc()[-1500:]})

        def _overview(self):
            if ctx.empty:
                return self._send(200, {"empty": True, "platform": "?",
                                        "tools": {"exiftool": tools_ext.exiftool_path() or "",
                                                  "vlc": tools_ext.vlc_path() or ""},
                                        "counts": {"apps": 0, "convos": 0, "media": 0, "dbs": 0, "artifacts": 0}})
            r = ctx.result
            apps = []
            for a in r.get("apps", []):
                kinds = {}
                for art in a.get("artifacts", []):
                    tp = (art.get("type") or "file").lower()
                    kinds[tp] = kinds.get(tp, 0) + 1
                apps.append({"name": a["name"], "id": a["id"], "guid": a.get("guid"),
                             "platform": a.get("platform"), "store_url": a.get("store_url"),
                             "count": a.get("artifact_count", len(a.get("artifacts", []))),
                             "kinds": kinds})
            apps.sort(key=lambda x: (-x["count"], x["name"].lower()))
            return self._send(200, {
                "platform": ctx.platform, "root": str(ctx.root),
                "device_info": r.get("device_info", {}), "secrets": r.get("secrets", {}),
                "apps": apps, "counts": {
                    "apps": len(apps), "convos": len(ctx.messaging),
                    "messages": sum(m["count"] for m in ctx.messaging),
                    "media": len(ctx.media), "dbs": len(ctx.dbs),
                    "artifacts": sum(a["count"] for a in apps)},
                "tools": {"exiftool": tools_ext.exiftool_path() or "",
                          "vlc": tools_ext.vlc_path() or ""}})

        def _find_app(self, q):
            aid = (q.get("id") or [""])[0]
            guid = (q.get("guid") or [""])[0]
            for a in ctx.result.get("apps", []):
                if a["id"] == aid and (not guid or str(a.get("guid")) == guid):
                    return a
            return None

        def _app(self, q):
            a = self._find_app(q)
            if not a:
                return self._send(404, {"error": "app not found"})
            arts = []
            for i, art in enumerate(a.get("artifacts", [])):
                arts.append({"idx": i, "name": os.path.basename(art.get("file", "")),
                             "rel": art.get("rel"), "type": art.get("type"),
                             "size": art.get("size"), "sha1": art.get("sha1"),
                             "catalog_path": art.get("catalog_path"),
                             "has_sqlite": "sqlite" in art, "has_plist": "plist" in art,
                             "has_xml": "xml" in art, "file": art.get("file")})
            return self._send(200, {"name": a["name"], "id": a["id"], "guid": a.get("guid"),
                                    "platform": a.get("platform"), "store_url": a.get("store_url"),
                                    "container": a.get("container"), "artifacts": arts})

        def _artifact(self, q):
            a = self._find_app(q)
            if not a:
                return self._send(404, {"error": "app not found"})
            try:
                idx = int((q.get("idx") or ["-1"])[0])
                art = a["artifacts"][idx]
            except (ValueError, IndexError):
                return self._send(404, {"error": "artifact not found"})
            return self._send(200, art)

        def _conversation(self, q):
            fp = (q.get("file") or [""])[0]
            table = (q.get("table") or [""])[0]
            if not ctx.ok_path(fp):
                return self._send(403, {"error": "forbidden"})
            try:
                return self._send(200, build_conversation(fp, table))
            except sqlite3.Error as e:
                return self._send(500, {"error": str(e)})

        def _sql(self, payload):
            fp = payload.get("file", "")
            sql = (payload.get("sql") or "").strip()
            if not ctx.ok_path(fp):
                return self._send(403, {"error": "forbidden path"})
            low = sql.lstrip("(").lower()
            if not low.startswith(("select", "with", "explain", "pragma")):
                return self._send(400, {"error": "Only SELECT / WITH / EXPLAIN / PRAGMA queries are allowed (read-only)."})
            if ";" in sql.rstrip(";"):
                return self._send(400, {"error": "One statement at a time."})
            try:
                con = _conn_ro(fp)
                con.row_factory = sqlite3.Row
                cur = con.execute(sql)
                cols = [d[0] for d in cur.description] if cur.description else []
                rows = []
                for r in cur.fetchmany(2000):
                    d = dict(r)
                    for k, v in list(d.items()):
                        if isinstance(v, bytes):
                            d[k] = f"<{len(v)} bytes>"
                    rows.append(d)
                con.close()
                return self._send(200, {"columns": cols, "rows": rows, "truncated": len(rows) >= 2000})
            except sqlite3.Error as e:
                return self._send(400, {"error": str(e)})

        def _preview(self, p):
            if not ctx.ok_path(p):
                return self._send(403, {"error": "forbidden"})
            # 1) built-in embedded-JPEG extraction (no external tools)
            jpg = metadata.embedded_jpeg(p)
            if jpg:
                return self._send(200, jpg, "image/jpeg")
            # 2) optional ExifTool preview, if present
            import tempfile
            tmp = Path(tempfile.gettempdir()) / ("igor_prev_" + str(abs(hash(p))) + ".jpg")
            got = tools_ext.exif_preview(p, tmp)
            if got and os.path.isfile(got):
                return self._file(str(got))
            return self._send(404, {"error": "no preview"})

        def _meta(self, p):
            if not ctx.ok_path(p):
                return self._send(403, {"error": "forbidden"})
            return self._send(200, {"groups": metadata.extract(p),
                                    "exiftool": bool(tools_ext.exiftool_path())})

        def _exif(self, p):
            if not ctx.ok_path(p):
                return self._send(403, {"error": "forbidden"})
            return self._send(200, tools_ext.exif(p))

        def _vlc(self, p):
            if not ctx.ok_path(p):
                return self._send(403, {"error": "forbidden"})
            return self._send(200, tools_ext.open_in_vlc(p))

        def _viewer(self, q):
            p = (q.get("path") or [""])[0]
            kind = (q.get("kind") or [""])[0]
            if not ctx.ok_path(p):
                return self._send(403, {"error": "forbidden"})
            ext = os.path.splitext(p)[1].lower()
            try:
                if kind == "plist" or ext == ".plist":
                    return self._send(200, {"kind": "plist", **engine._dump_plist(p)})
                if kind == "xml" or ext == ".xml":
                    return self._send(200, {"kind": "xml", **engine._dump_xml(p)})
                if kind == "json" or ext == ".json":
                    txt = Path(p).read_text("utf-8", "replace")
                    try:
                        return self._send(200, {"kind": "json", "data": json.loads(txt)})
                    except ValueError:
                        return self._send(200, {"kind": "text", "text": txt[:200000]})
                if kind == "sqlite" or ext in (".db", ".sqlite", ".sqlite3"):
                    return self._send(200, {"kind": "sqlite", **engine._dump_sqlite(p)})
                txt = Path(p).read_text("utf-8", "replace")[:200000]
                return self._send(200, {"kind": "text", "text": txt})
            except Exception as e:  # noqa: BLE001
                return self._send(500, {"error": str(e)})

    return H


def _free_port(pref):
    for port in [pref] + list(range(pref + 1, pref + 25)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    return pref


def serve(result=None, root=None, platform=None, port=8731, open_browser=True):
    ctx = _Ctx(result, root, platform)
    port = _free_port(port)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(ctx))
    url = f"http://127.0.0.1:{port}/"
    print(f"[igor] workbench ready -> {url}")
    if ctx.empty:
        print("[igor]   no source loaded — add one in the workbench (Source tab)")
    else:
        print(f"[igor]   apps={len(ctx.result.get('apps', []))}  conversations={len(ctx.convos)}  "
              f"databases={len(ctx.dbs)}  media={len(ctx.media)}")
    print(f"[igor]   exiftool={'yes' if tools_ext.exiftool_path() else 'no'}  "
          f"vlc={'yes' if tools_ext.vlc_path() else 'no'}")
    print("[igor] press Ctrl+C to stop")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[igor] stopped")
        httpd.shutdown()


INDEX_HTML = '<!doctype html><html lang="en"><head><meta charset="utf-8">\n<meta name="viewport" content="width=device-width,initial-scale=1"><title>IGOR — Mobile Forensics Workbench</title>\n<style>\n:root{--g:#39ff88;--g2:#1f9d57;--bg:#06100a;--bg2:#0a1810;--pan:#0c1b12;--pan2:#102a1b;\n--line:#15402a;--line2:#1d5a3a;--txt:#cfeeda;--dim:#6fae8c;--amber:#ffcf5c;--red:#ff6b6b;--blue:#7cc6ff}\n*{box-sizing:border-box}html,body{margin:0;height:100%}\nbody{background:var(--bg);color:var(--txt);font:13px/1.5 "Segoe UI",system-ui,sans-serif;overflow:hidden}\ncode,pre,.mono,.tt{font-family:"Cascadia Code","Consolas","Courier New",monospace}\n::-webkit-scrollbar{width:10px;height:10px}::-webkit-scrollbar-thumb{background:#163c27;border-radius:6px}\n::-webkit-scrollbar-track{background:transparent}\n#shell{display:grid;grid-template-columns:230px 1fr;grid-template-rows:48px 1fr 24px;height:100vh}\nheader{grid-column:1/3;display:flex;align-items:center;gap:14px;padding:0 14px;background:linear-gradient(90deg,#071510,#0a1d13);\nborder-bottom:1px solid var(--line2)}\n.logo{display:flex;align-items:center;gap:9px;font-weight:800;letter-spacing:3px}\n.logo .mark{width:26px;height:26px;border:2px solid var(--g);border-radius:6px;display:grid;place-items:center;\ncolor:var(--g);font-size:15px;box-shadow:0 0 12px #1c8f5055;background:#06160d}\n.logo b{color:var(--g);text-shadow:0 0 10px #1c8f5066}.logo small{color:var(--dim);font-weight:600;letter-spacing:1px;font-size:10px}\nheader .dev{margin-left:8px;color:var(--dim);font-size:12px}header .dev b{color:var(--txt)}\nheader .sp{flex:1}\nheader .stat{display:flex;gap:16px;font-size:11px;color:var(--dim)}\nheader .stat b{color:var(--g);font-size:15px;display:block;text-align:center}\nnav{background:var(--bg2);border-right:1px solid var(--line);overflow:auto;padding:8px 0}\nnav .grp{padding:8px 14px 4px;color:var(--dim);font-size:10px;letter-spacing:2px;text-transform:uppercase}\nnav a{display:flex;align-items:center;gap:9px;padding:8px 14px;color:var(--txt);cursor:pointer;border-left:3px solid transparent;text-decoration:none}\nnav a:hover{background:#0e2416}nav a.on{background:#102c1b;border-left-color:var(--g);color:var(--g)}\nnav a .ic{width:18px;text-align:center;opacity:.9}nav a .ct{margin-left:auto;background:#123?;color:var(--dim);font-size:10px;\nbackground:#0c2015;border:1px solid var(--line);border-radius:10px;padding:0 7px}\nmain{overflow:auto;padding:16px 18px;position:relative}\nfooter{grid-column:1/3;display:flex;align-items:center;gap:16px;padding:0 14px;background:#07140d;border-top:1px solid var(--line);\ncolor:var(--dim);font-size:11px}\nfooter .tool{display:flex;align-items:center;gap:5px}.pill{width:8px;height:8px;border-radius:50%;background:var(--red)}.pill.on{background:var(--g);box-shadow:0 0 6px var(--g)}\nh1{font-size:18px;margin:0 0 2px;color:var(--g);letter-spacing:1px}.sub{color:var(--dim);margin:0 0 16px}\n.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:12px;margin-bottom:18px}\n.card{background:var(--pan);border:1px solid var(--line);border-radius:10px;padding:13px 15px}\n.card .k{color:var(--dim);font-size:11px;letter-spacing:1px;text-transform:uppercase}\n.card .v{font-size:26px;font-weight:800;color:var(--g);margin-top:3px}\n.panel{background:var(--pan);border:1px solid var(--line);border-radius:10px;margin-bottom:16px;overflow:hidden}\n.panel h2{font-size:12px;letter-spacing:2px;text-transform:uppercase;color:var(--dim);margin:0;padding:11px 15px;\nborder-bottom:1px solid var(--line);background:#0a1d13}\n.panel .body{padding:14px 15px}\n.kv{display:grid;grid-template-columns:200px 1fr;gap:2px 14px}\n.kv .k{color:var(--dim)}.kv .src{color:#3f6d54;font-size:11px;margin-left:8px}\ntable.grid{width:100%;border-collapse:collapse;font-size:12px}\ntable.grid th{text-align:left;color:var(--dim);font-weight:600;padding:6px 9px;border-bottom:1px solid var(--line2);position:sticky;top:0;background:#0a1d13}\ntable.grid td{padding:5px 9px;border-bottom:1px solid #0f2819;vertical-align:top;max-width:460px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}\ntable.grid tr:hover td{background:#0e2416}\n.appgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:11px}\n.app{background:var(--pan2);border:1px solid var(--line);border-radius:9px;padding:12px;cursor:pointer;transition:.1s}\n.app:hover{border-color:var(--g2);transform:translateY(-1px)}\n.app .nm{font-weight:700;color:var(--txt);margin-bottom:2px}.app .id{color:var(--dim);font-size:10px;word-break:break-all}\n.app .kinds{margin-top:8px;display:flex;flex-wrap:wrap;gap:4px}\n.tag{font-size:10px;padding:1px 7px;border-radius:9px;border:1px solid var(--line2);color:var(--dim)}\n.tag.sqlite{color:var(--blue);border-color:#24526f}.tag.plist{color:var(--amber);border-color:#6f5a24}\n.tag.media,.tag.jpg,.tag.png,.tag.various{color:#ff9bd0;border-color:#6f2452}\n.split{display:grid;grid-template-columns:300px 1fr;gap:0;border:1px solid var(--line);border-radius:10px;overflow:hidden;height:calc(100vh - 150px)}\n.split .l{background:var(--bg2);border-right:1px solid var(--line);overflow:auto}\n.split .r{overflow:auto;background:var(--pan)}\n.litem{padding:9px 13px;border-bottom:1px solid #0f2819;cursor:pointer}\n.litem:hover{background:#0e2416}.litem.on{background:#102c1b;border-left:3px solid var(--g)}\n.litem .t{color:var(--txt);font-size:12px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.litem .m{color:var(--dim);font-size:10px}\n.btn{background:#10311e;border:1px solid var(--line2);color:var(--g);border-radius:7px;padding:7px 13px;cursor:pointer;font:inherit}\n.btn:hover{background:#15422a}.btn.sm{padding:3px 9px;font-size:11px}\n.btn.ghost{background:transparent;color:var(--dim)}\ninput,select,textarea{background:#08160e;border:1px solid var(--line2);color:var(--txt);border-radius:7px;padding:7px 10px;font:inherit}\ntextarea.sql{width:100%;min-height:90px;font-family:"Cascadia Code",monospace;resize:vertical}\n.bubbles{display:flex;flex-direction:column;gap:7px;padding:16px}\n.bub{max-width:68%;padding:8px 12px;border-radius:13px;background:#12291b;border:1px solid var(--line);align-self:flex-start;white-space:pre-wrap;word-break:break-word}\n.bub.me{align-self:flex-end;background:#15402a;border-color:var(--line2)}\n.bub .meta{display:block;font-size:10px;color:var(--dim);margin-top:4px}\n.appicon{width:30px;height:30px;min-width:30px;border-radius:8px;border:1px solid;display:grid;place-items:center;font-size:16px}\n.msgapp .t{font-size:13px}\n.bub .who{display:block;font-size:10px;color:var(--g2);font-weight:700;margin-bottom:3px}\n.gal{display:grid;grid-template-columns:repeat(auto-fill,minmax(130px,1fr));gap:10px}\n.gal .m{background:var(--pan2);border:1px solid var(--line);border-radius:8px;overflow:hidden;cursor:pointer;position:relative}\n.gal .m img{width:100%;height:120px;object-fit:cover;display:block;background:#06120b}\n.gal .m .ph{height:120px;display:grid;place-items:center;color:var(--dim);font-size:28px}\n.gal .m .cap{padding:5px 7px;font-size:10px;color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n.gal .m .bdg{position:absolute;top:5px;right:5px;background:#000a;border:1px solid var(--line2);border-radius:5px;font-size:9px;padding:1px 5px;color:var(--g)}\n.chips{display:flex;gap:7px;flex-wrap:wrap;margin-bottom:12px}\n.chip{padding:4px 11px;border:1px solid var(--line2);border-radius:14px;color:var(--dim);cursor:pointer;font-size:12px}\n.chip.on{background:#10311e;color:var(--g);border-color:var(--g2)}\npre.dump{background:#07140d;border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto;max-height:70vh;color:#bfe9d2;font-size:12px}\n.note{color:var(--amber);background:#2a230c;border:1px solid #6f5a24;border-radius:8px;padding:9px 13px;margin-bottom:12px}\n.muted{color:var(--dim)}.g{color:var(--g)}.crumb{color:var(--dim);margin-bottom:12px;font-size:12px}.crumb b{color:var(--g)}\ndetails.tbl{border:1px solid var(--line);border-radius:8px;margin-bottom:9px;overflow:hidden}\ndetails.tbl>summary{padding:8px 12px;cursor:pointer;background:#0a1d13;color:var(--txt)}\ndetails.tbl>summary .c{color:var(--dim);font-size:11px;margin-left:8px}\n.modal{position:fixed;inset:0;background:#000c;display:none;place-items:center;z-index:50;padding:30px}\n.modal.on{display:grid}.modal .box{background:var(--pan);border:1px solid var(--line2);border-radius:12px;max-width:94vw;max-height:92vh;overflow:auto;padding:16px}\n.modal img{max-width:88vw;max-height:70vh;display:block;margin:auto;border-radius:8px}\n.modal .x{float:right;cursor:pointer;color:var(--dim);font-size:20px}\n.loading{color:var(--dim);padding:30px;text-align:center}\n.flex{display:flex;gap:10px;align-items:center}.wrap{white-space:normal!important}\n</style></head><body>\n<div id="shell">\n  <header>\n    <div class="logo"><div class="mark">ɪ</div><div><b>IGOR</b><br><small>MOBILE FORENSICS</small></div></div>\n    <div class="dev" id="devbar">—</div><div class="sp"></div>\n    <div class="stat" id="hstat"></div>\n  </header>\n  <nav id="nav"></nav>\n  <main id="main"><div class="loading">Loading case…</div></main>\n  <footer>\n    <span>IGOR v1.8 · read-only workbench</span><div class="sp" style="flex:1"></div>\n    <span class="tool"><span class="pill" id="pex"></span>ExifTool</span>\n    <span class="tool"><span class="pill" id="pvl"></span>VLC</span>\n    <span id="froot" class="muted"></span>\n  </footer>\n</div>\n<div class="modal" id="modal"><div class="box" id="mbox"></div></div>\n<script>\nconst $=s=>document.querySelector(s); const ce=(t,c,h)=>{const e=document.createElement(t);if(c)e.className=c;if(h!=null)e.innerHTML=h;return e};\nconst esc=s=>(s==null?\'\':String(s)).replace(/[&<>]/g,m=>({\'&\':\'&amp;\',\'<\':\'&lt;\',\'>\':\'&gt;\'}[m]));\nconst api=async(u,o)=>{const r=await fetch(u,o);return r.json()};\nlet OV=null, VIEW=\'dash\';\nconst NAV=[[\'dash\',\'▦\',\'Dashboard\'],[\'apps\',\'▤\',\'Apps & Artifacts\'],[\'convo\',\'💬\',\'Conversations\'],\n[\'media\',\'▣\',\'Media Gallery\'],[\'sql\',\'⌘\',\'SQL Workbench\'],[\'device\',\'ⓘ\',\'Device & Accounts\'],[\'secrets\',\'🔑\',\'Keychain / Keystore\'],[\'source\',\'＋\',\'Source\']];\n\nfunction renderNav(){\n  const n=$(\'#nav\'); n.innerHTML=\'<div class="grp">Examiner</div>\';\n  const c=OV.counts;\n  const cnt={dash:\'\',apps:c.apps,convo:c.convos,media:c.media,sql:c.dbs,device:\'\',secrets:\'\',source:\'\'};\n  NAV.forEach(([id,ic,lbl])=>{const a=ce(\'a\',VIEW===id?\'on\':\'\');a.onclick=()=>go(id);\n    a.innerHTML=`<span class="ic">${ic}</span><span>${lbl}</span>`+(cnt[id]!==\'\'?`<span class="ct">${cnt[id]}</span>`:\'\');\n    n.appendChild(a);});\n}\nfunction go(v){VIEW=v;renderNav();const m=$(\'#main\');m.innerHTML=\'<div class="loading">…</div>\';({dash:dash,apps:apps,convo:convo,media:media,sql:sql,device:device,secrets:secrets,source:source}[v])(m);}\n\nfunction dash(m){\n  const c=OV.counts, di=OV.device_info||{};\n  const name=pick(di,\'Device name\',\'Device Name\',\'Product Name\')||\'Unknown device\';\n  m.innerHTML=`<h1>CASE DASHBOARD</h1><p class="sub">${esc(OV.platform.toUpperCase())} extraction · ${esc(OV.root)}</p>\n  <div class="cards">\n   ${cardHtml(\'Apps detected\',c.apps)}${cardHtml(\'Artifacts\',c.artifacts)}\n   ${cardHtml(\'Conversations\',c.convos)}${cardHtml(\'Databases\',c.dbs)}${cardHtml(\'Media files\',c.media)}\n  </div>\n  <div class="panel"><h2>Device</h2><div class="body" id="dv"></div></div>\n  <div class="panel"><h2>Top apps by artifacts</h2><div class="body"><div class="appgrid" id="ag"></div></div></div>`;\n  $(\'#dv\').innerHTML=deviceKV(di);\n  const ag=$(\'#ag\');OV.apps.slice(0,12).forEach(a=>ag.appendChild(appCard(a)));\n}\nconst cardHtml=(k,v)=>`<div class="card"><div class="k">${k}</div><div class="v">${v}</div></div>`;\nfunction dval(v){if(Array.isArray(v))return v.map(x=>x&&typeof x===\'object\'?x.value:x).filter(x=>x!=null&&x!==\'\').join(\' / \');return (v&&typeof v===\'object\')?v.value:v;}\nfunction dsrc(v){if(Array.isArray(v)){const s=v.map(x=>x&&typeof x===\'object\'?x.source:\'\').filter(Boolean);return s.join(\', \');}return (v&&typeof v===\'object\')?v.source:\'\';}\nfunction pick(o,...ks){for(const k of ks){if(o&&o[k]!=null){const d=dval(o[k]);if(d!==\'\')return d;}}return \'\'}\nfunction deviceKV(di){if(!di||!Object.keys(di).length)return \'<span class="muted">No device identifiers recovered.</span>\';\n  let h=\'<div class="kv">\';for(const[k,v]of Object.entries(di)){const val=dval(v);const src=dsrc(v);\n   h+=`<div class="k">${esc(k)}</div><div>${esc(val)}${src?`<span class="src">${esc(src)}</span>`:\'\'}</div>`;}return h+\'</div>\';}\nfunction appCard(a){const el=ce(\'div\',\'app\');el.onclick=()=>openApp(a.id,a.guid);\n const kinds=Object.entries(a.kinds||{}).map(([k,n])=>`<span class="tag ${esc(k)}">${esc(k)} ${n}</span>`).join(\'\');\n el.innerHTML=`<div class="nm">${esc(a.name)}</div><div class="id">${esc(a.id)}</div><div class="kinds">${kinds}</div>`;return el;}\n\nfunction apps(m){m.innerHTML=`<h1>APPS &amp; ARTIFACTS</h1><p class="sub">${OV.apps.length} apps parsed from poster catalog</p>\n <div class="appgrid" id="ag"></div>`;const ag=$(\'#ag\');OV.apps.forEach(a=>ag.appendChild(appCard(a)));}\n\nasync function openApp(id,guid){\n  const m=$(\'#main\');m.innerHTML=\'<div class="loading">Loading app…</div>\';\n  const d=await api(`/api/app?id=${encodeURIComponent(id)}&guid=${encodeURIComponent(guid||\'\')}`);\n  m.innerHTML=`<div class="crumb"><span class="g" style="cursor:pointer" onclick="go(\'apps\')">Apps</span> › <b>${esc(d.name)}</b></div>\n   <h1>${esc(d.name)}</h1><p class="sub mono">${esc(d.id)} ${d.guid?\'· \'+esc(d.guid):\'\'} ${d.store_url?`· <a class="g" href="${esc(d.store_url)}" target="_blank">store ↗</a>`:\'\'}</p>\n   <div class="split"><div class="l" id="alist"></div><div class="r" id="adet"><div class="loading">Select an artifact</div></div></div>`;\n  const L=$(\'#alist\');\n  d.artifacts.forEach(a=>{const it=ce(\'div\',\'litem\');it.onclick=()=>{[...L.children].forEach(x=>x.classList.remove(\'on\'));it.classList.add(\'on\');showArtifact(id,guid,a);};\n    const tp=a.has_sqlite?\'sqlite\':a.has_plist?\'plist\':a.has_xml?\'xml\':(a.type||\'file\');\n    it.innerHTML=`<div class="t">${esc(a.name||\'(file)\')}</div><div class="m">${esc(a.rel||\'\')} · <span class="tag ${esc(tp)}">${esc(tp)}</span> · ${fmtSize(a.size)}</div>`;L.appendChild(it);});\n  if(!d.artifacts.length)L.innerHTML=\'<div class="loading">No artifacts</div>\';\n}\nconst fmtSize=b=>b==null?\'?\':b<1024?b+\' B\':b<1048576?(b/1024).toFixed(1)+\' KB\':(b/1048576).toFixed(1)+\' MB\';\n\nasync function showArtifact(id,guid,meta){\n  const R=$(\'#adet\');R.innerHTML=\'<div class="loading">…</div>\';\n  const a=await api(`/api/artifact?id=${encodeURIComponent(id)}&guid=${encodeURIComponent(guid||\'\')}&idx=${meta.idx}`);\n  let h=`<div style="padding:13px 15px"><div class="flex" style="justify-content:space-between"><b>${esc(meta.name)}</b>\n   <span class="muted mono">sha1:${esc((a.sha1||\'\').slice(0,16))}…</span></div>\n   <div class="muted mono" style="margin:4px 0 12px">${esc(a.file||\'\')}</div>`;\n  const ext=(meta.name||\'\').toLowerCase();\n  if(a.sqlite){h+=sqliteHtml(a.sqlite,a.file);}\n  else if(a.plist){h+=plistHtml(a.plist);}\n  else if(a.xml){h+=`<pre class="dump">${esc(a.xml.text||a.xml.error||\'\')}</pre>`;}\n  else if(MEDIA(ext)){h+=mediaInline(a.file,ext);}\n  else{h+=`<button class="btn sm" onclick="rawView(\'${enc(a.file)}\')">Open raw viewer</button>`;}\n  R.innerHTML=h+\'</div>\';\n}\nconst MEDIA=e=>/\\.(jpg|jpeg|png|gif|webp|bmp|heic|heif|mov|mp4|m4v|3gp|avi|mkv|m4a|mp3|wav|amr|caf)$/.test(e);\nconst enc=encodeURIComponent;\nfunction sqliteHtml(sq,file){if(sq.error)return `<div class="note">SQLite: ${esc(sq.error)}</div>`;\n let h=`<div class="flex" style="margin-bottom:10px"><button class="btn sm" onclick="sqlFrom(\'${enc(file)}\')">⌘ Query in SQL Workbench</button></div>`;\n (sq.tables||[]).forEach(t=>{if(t.error){h+=`<details class="tbl"><summary>${esc(t.name)} <span class="c">error</span></summary><div style="padding:9px">${esc(t.error)}</div></details>`;return;}\n  h+=`<details class="tbl"><summary>${esc(t.name)}<span class="c">${t.rows} rows · ${(t.columns||[]).length} cols</span></summary>`+gridHtml(t.columns,t.sample)+\'</details>\';});\n return h;}\nfunction gridHtml(cols,rows){if(!rows||!rows.length)return \'<div style="padding:9px" class="muted">empty / no sample</div>\';\n let h=\'<div style="max-height:360px;overflow:auto"><table class="grid"><thead><tr>\'+cols.map(c=>`<th>${esc(c)}</th>`).join(\'\')+\'</tr></thead><tbody>\';\n rows.forEach(r=>{h+=\'<tr>\'+cols.map(c=>`<td title="${esc(r[c])}">${esc(r[c])}</td>`).join(\'\')+\'</tr>\';});return h+\'</tbody></table></div>\';}\nfunction plistHtml(pl){if(pl.error)return `<div class="note">plist: ${esc(pl.error)}</div>`;\n const v=pl.values||{};let h=\'<table class="grid"><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>\';\n for(const[k,val]of Object.entries(v))h+=`<tr><td class="mono">${esc(k)}</td><td class="wrap">${esc(val)}</td></tr>`;return h+\'</tbody></table>\';}\nconst metaBtn=f=>`<button class="btn sm" onclick="showMeta(\'${enc(f)}\')">ⓘ Metadata</button>`;\nfunction mediaInline(file,ext){\n if(/\\.(jpg|jpeg|png|gif|webp|bmp)$/.test(ext))return `<img style="max-width:100%;border-radius:8px" src="/api/file?path=${enc(file)}"><div class="flex" style="margin-top:9px">${metaBtn(file)}</div>`;\n if(/\\.(heic|heif)$/.test(ext))return `<img style="max-width:100%;border-radius:8px;background:#06120b" src="/api/preview?path=${enc(file)}" onerror="this.outerHTML=\'<div class=note>HEIC: no embedded preview to display. Metadata still available below.</div>\'"><div class="flex" style="margin-top:9px">${metaBtn(file)}</div>`;\n if(/\\.(mov|mp4|m4v|3gp|webm|ogg|avi|mkv)$/.test(ext))return `<video controls preload="metadata" style="max-width:100%;border-radius:8px;background:#000" src="/api/file?path=${enc(file)}"></video><div class="flex" style="margin-top:9px">${metaBtn(file)}<button class="btn sm ghost" onclick="vlc(\'${enc(file)}\')">↗ Open in VLC</button></div><div class="muted" style="margin-top:4px;font-size:11px">Plays inline when the browser supports the codec. HEVC .mov may need VLC.</div>`;\n if(/\\.(m4a|mp3|wav|aac|opus|ogg|amr|caf)$/.test(ext))return `<audio controls style="width:100%" src="/api/file?path=${enc(file)}"></audio><div class="flex" style="margin-top:9px">${metaBtn(file)}</div>`;\n return `<div class="flex">${metaBtn(file)}<button class="btn sm" onclick="rawView(\'${enc(file)}\')">Raw viewer</button></div>`;\n}\n\n// ---- conversations (messaging apps: name + icon on the left) ----\nlet MSG_APPS=[];\nasync function convo(m){\n const d=await api(\'/api/messaging\');MSG_APPS=d.apps;\n m.innerHTML=`<h1>CONVERSATIONS</h1><p class="sub">${d.apps.length} messaging apps parsed · ${d.apps.reduce((a,x)=>a+x.count,0)} messages</p>\n  <div class="split"><div class="l" id="cl"></div><div class="r" id="cr"><div class="loading">Select a messaging app</div></div></div>`;\n const L=$(\'#cl\');\n if(!d.apps.length){L.innerHTML=\'<div class="loading">No messaging apps detected.</div>\';return;}\n d.apps.forEach((a,i)=>{const it=ce(\'div\',\'litem msgapp\');it.onclick=()=>{[...L.children].forEach(x=>x.classList.remove(\'on\'));it.classList.add(\'on\');loadChat(a.key);};\n  it.innerHTML=`<div class="flex" style="gap:9px"><span class="appicon" style="background:${esc(a.color)}22;border-color:${esc(a.color)}66">${a.icon}</span>\n   <div style="min-width:0"><div class="t">${esc(a.name)}</div><div class="m">${a.count} msgs · ${a.chats} chats</div></div></div>`;\n  L.appendChild(it);});\n // auto-open the first (largest) app\n L.firstChild.classList.add(\'on\'); loadChat(d.apps[0].key);\n}\nasync function loadChat(key){\n const R=$(\'#cr\');R.innerHTML=\'<div class="loading">Loading conversations…</div>\';\n const d=await api(`/api/chat?key=${enc(key)}`);\n if(d.error){R.innerHTML=`<div class="note">${esc(d.error)}</div>`;return;}\n const srcs=(d.sources||[]).map(s=>`<div class="mono muted" style="font-size:11px">${esc(s.source_path)}</div>`).join(\'\');\n let h=`<div style="padding:12px 15px;border-bottom:1px solid var(--line)"><div class="flex"><span class="appicon" style="background:${esc(d.color)}22;border-color:${esc(d.color)}66">${d.icon}</span><b style="font-size:15px">${esc(d.name)}</b></div>\n   <div style="margin-top:6px">${srcs||\'<span class=muted>—</span>\'}</div></div>`;\n if(!d.threads.length){R.innerHTML=h+\'<div class="loading">No readable messages parsed (content may be encrypted or in a binary format).</div>\';return;}\n if(d.threads.length>1){h+=\'<div class="chips" style="padding:10px 15px 0" id="thchips"></div>\';}\n h+=\'<div id="thwrap"></div>\';R.innerHTML=h;\n const wrap=$(\'#thwrap\');\n const draw=i=>{const t=d.threads[i];wrap.innerHTML=\'<div class="bubbles">\'+t.messages.map(msgBub).join(\'\')+\'</div>\';};\n if(d.threads.length>1){const ch=$(\'#thchips\');d.threads.forEach((t,i)=>{const c=ce(\'div\',\'chip\'+(i===0?\' on\':\'\'));\n   c.textContent=(!t.id||t.id===\'null\'||t.id===\'None\'?\'(chat)\':t.id)+\' · \'+t.count;c.onclick=()=>{[...ch.children].forEach(x=>x.classList.remove(\'on\'));c.classList.add(\'on\');draw(i);};ch.appendChild(c);});}\n draw(0);\n}\nconst _showSender=s=>s&&!/^[0-9]+$/.test(s)&&s!==\'None\'&&s!==\'null\';\nconst msgBub=m=>`<div class="bub${m.me?\' me\':\'\'}">${(!m.me&&_showSender(m.sender))?`<span class="who">${esc(m.sender)}</span>`:\'\'}${esc(m.text)}<span class="meta">${esc(m.time||\'\')}</span></div>`;\n\n// ---- media gallery\nasync function media(m){\n const d=await api(\'/api/media\');MEDIA_DATA=d;\n const imgs=d.items.filter(x=>x.kind===\'image\').length,vids=d.items.filter(x=>x.kind===\'video\').length,auds=d.items.filter(x=>x.kind===\'audio\').length;\n m.innerHTML=`<h1>MEDIA GALLERY</h1><p class="sub">${d.items.length} media files from parsed apps · ${imgs} images · ${vids} videos · ${auds} audio</p>\n  <div class="muted" style="font-size:11px;margin-bottom:10px">Built-in viewer & metadata — no external tools needed.${d.has_exif?\' ExifTool detected (full metadata dumps available).\':\' Add ExifTool for fuller dumps.\'}${!d.has_vlc&&vids?\' Add VLC to play HEVC/.mov the browser can\\\'t.\':\'\'}</div>\n  <div class="chips" id="mfilt"></div><div class="gal" id="gal"></div>`;\n const chips=[[\'all\',\'All\'],[\'image\',\'Images\'],[\'video\',\'Videos\'],[\'audio\',\'Audio\']];const cf=$(\'#mfilt\');\n chips.forEach(([k,l],i)=>{const c=ce(\'div\',\'chip\'+(i===0?\' on\':\'\'));c.textContent=l;c.onclick=()=>{[...cf.children].forEach(x=>x.classList.remove(\'on\'));c.classList.add(\'on\');drawGal(k);};cf.appendChild(c);});\n drawGal(\'all\');\n}\nlet MEDIA_DATA={items:[]};\nfunction drawGal(filt){const g=$(\'#gal\');g.innerHTML=\'\';const items=MEDIA_DATA.items.filter(x=>filt===\'all\'||x.kind===filt);\n if(!items.length){g.innerHTML=\'<div class="loading">No media.</div>\';return;}\n items.slice(0,600).forEach(it=>{const el=ce(\'div\',\'m\');el.onclick=()=>openMedia(it);\n  let thumb;if(it.browser)thumb=`<img loading="lazy" src="/api/file?path=${enc(it.file)}">`;\n   else if(it.kind===\'image\')thumb=`<img loading="lazy" src="/api/preview?path=${enc(it.file)}" onerror="this.replaceWith(Object.assign(document.createElement(\'div\'),{className:\'ph\',textContent:\'🖼\'}))">`;\n   else thumb=`<div class="ph">${it.kind===\'video\'?\'🎞\':\'🎵\'}</div>`;\n  el.innerHTML=thumb+`<div class="bdg">${esc(it.ext.replace(\'.\',\'\'))}</div><div class="cap" title="${esc(it.name)}">${esc(it.name)}</div>`;g.appendChild(el);});\n}\nfunction openMedia(it){const mb=$(\'#mbox\');let body;const f=enc(it.file);\n if(it.browser)body=`<img src="/api/file?path=${f}">`;\n else if(it.kind===\'image\')body=`<img src="/api/preview?path=${f}" style="background:#06120b" onerror="this.outerHTML=\'<div class=note>No embedded preview to display. Metadata is still available below.</div>\'">`;\n else if(it.kind===\'audio\')body=`<audio controls autoplay style="width:460px" src="/api/file?path=${f}"></audio>`;\n else body=`<video controls autoplay preload="metadata" style="max-width:88vw;max-height:66vh;background:#000;border-radius:8px" src="/api/file?path=${f}"></video><div class="muted" style="margin-top:6px;font-size:11px">Plays inline when the browser supports the codec; HEVC .mov may need VLC.</div>`;\n mb.innerHTML=`<span class="x" onclick="closeModal()">✕</span><div style="margin-bottom:10px"><b>${esc(it.name)}</b> <span class="muted mono">· ${esc(it.app)}</span></div>\n  ${body}<div class="flex" style="margin-top:12px">\n   ${metaBtn(it.file)}\n   ${it.kind===\'video\'?`<button class="btn sm ghost" onclick="vlc(\'${f}\')">↗ Open in VLC</button>`:\'\'}\n   <span class="muted mono">${esc(it.rel||\'\')}</span></div><div id="exifout"></div>`;\n $(\'#modal\').classList.add(\'on\');\n}\nfunction closeModal(){$(\'#modal\').classList.remove(\'on\');}\n$(\'#modal\').onclick=e=>{if(e.target.id===\'modal\')closeModal();};\n\nasync function showMeta(path){let out=$(\'#exifout\');if(!out){openModalPlain();out=$(\'#exifout\');}\n out.innerHTML=\'<div class="loading">Reading metadata…</div>\';\n const d=await api(`/api/meta?path=${path}`);\n const g=d.groups||{};let h=\'<div style="margin-top:14px"><h3 class="g" style="margin:0 0 8px">Metadata</h3>\';\n const order=[\'General\',\'Image\',\'EXIF\',\'Video\',\'GPS\'];\n const keys=Object.keys(g).sort((a,b)=>{const ia=order.indexOf(a),ib=order.indexOf(b);return (ia<0?9:ia)-(ib<0?9:ib);});\n let any=false;\n for(const grp of keys){const vals=g[grp];if(!vals||typeof vals!==\'object\'){continue;}any=true;\n  h+=`<div class="panel" style="margin-bottom:10px"><h2>${esc(grp)}</h2><div class="body"><table class="grid"><tbody>`;\n  for(const[k,v]of Object.entries(vals)){\n   let cell=esc(v);\n   if(k===\'GoogleMaps\')cell=`<a class="g" href="${esc(v)}" target="_blank">${esc(v)} ↗</a>`;\n   h+=`<tr><td class="mono" style="color:var(--dim);white-space:nowrap">${esc(k)}</td><td class="wrap">${cell}</td></tr>`;}\n  h+=\'</tbody></table></div></div>\';}\n if(!any)h+=\'<div class="muted">No metadata found.</div>\';\n if(d.exiftool)h+=`<button class="btn sm ghost" onclick="exifFull(\'${path}\')">ExifTool — full dump</button>`;\n out.innerHTML=h+\'</div>\';}\nasync function exifFull(path){const out=$(\'#exifout\');out.innerHTML+=\'<div class="loading">Running ExifTool…</div>\';\n const d=await api(`/api/exif?path=${path}`);\n if(d._error){out.innerHTML+=`<div class="note">${esc(d._error)}</div>`;return;}\n let h=\'<pre class="dump">\';for(const[grp,vals]of Object.entries(d)){if(grp===\'SourceFile\')continue;\n  if(vals&&typeof vals===\'object\'){h+=`\\n<b class="g">[${esc(grp)}]</b>\\n`;for(const[k,v]of Object.entries(vals))h+=`  ${esc(k)}: ${esc(v)}\\n`;}\n  else h+=`${esc(grp)}: ${esc(vals)}\\n`;}out.innerHTML+=h+\'</pre>\';}\nfunction openModalPlain(){$(\'#mbox\').innerHTML=\'<span class="x" onclick="closeModal()">✕</span><div id="exifout"></div>\';$(\'#modal\').classList.add(\'on\');}\nasync function vlc(path){const d=await api(`/api/vlc?path=${path}`);if(d.error)alert(d.error);}\nasync function rawView(path){const d=await api(`/api/viewer?path=${path}`);$(\'#mbox\').innerHTML=\'<span class="x" onclick="closeModal()">✕</span>\'+viewerHtml(d);$(\'#modal\').classList.add(\'on\');}\nfunction viewerHtml(d){if(d.error)return `<div class="note">${esc(d.error)}</div>`;\n if(d.kind===\'plist\')return \'<h3 class="g">plist</h3>\'+plistHtml(d);\n if(d.kind===\'json\')return \'<h3 class="g">JSON</h3><pre class="dump">\'+esc(JSON.stringify(d.data,null,2))+\'</pre>\';\n if(d.kind===\'xml\')return \'<h3 class="g">XML</h3><pre class="dump">\'+esc(d.text||\'\')+\'</pre>\';\n if(d.kind===\'sqlite\')return \'<h3 class="g">SQLite</h3>\'+sqliteHtml(d,\'\');\n return \'<pre class="dump">\'+esc(d.text||\'\')+\'</pre>\';}\n\n// ---- SQL workbench\nlet SQL_DBS=[],SQL_CUR=null;\nasync function sql(m){const d=await api(\'/api/dbs\');SQL_DBS=d.dbs;\n m.innerHTML=`<h1>SQL WORKBENCH</h1><p class="sub">${d.dbs.length} databases · read-only (SELECT / WITH / PRAGMA)</p>\n  <div class="split"><div class="l" id="sl"></div><div class="r" style="padding:15px" id="sr">\n   <div class="loading">Pick a database, or click “Query in SQL Workbench” from any SQLite artifact.</div></div></div>`;\n const L=$(\'#sl\');d.dbs.forEach(db=>{const it=ce(\'div\',\'litem\');it.onclick=()=>pickDb(db);\n  it.innerHTML=`<div class="t">${esc(db.name)}</div><div class="m">${esc(db.app)} · ${db.tables.length} tables</div>`;L.appendChild(it);});\n if(SQL_PENDING){const db=d.dbs.find(x=>x.file===SQL_PENDING);SQL_PENDING=null;if(db)pickDb(db);}\n}\nlet SQL_PENDING=null;\nfunction sqlFrom(file){SQL_PENDING=decodeURIComponent(file);go(\'sql\');}\nfunction pickDb(db){SQL_CUR=db;const R=$(\'#sr\');\n const tbls=db.tables.map(t=>`<option value="${esc(t.name)}">${esc(t.name)} (${t.rows})</option>`).join(\'\');\n R.innerHTML=`<div class="flex" style="margin-bottom:8px"><b>${esc(db.name)}</b><span class="muted mono">${esc(db.file)}</span></div>\n  <div class="flex" style="margin-bottom:8px"><select id="tsel" onchange="fillSel()">${tbls}</select>\n   <button class="btn sm" onclick="fillSel()">SELECT *</button></div>\n  <textarea class="sql" id="sqlq" spellcheck="false"></textarea>\n  <div class="flex" style="margin:8px 0"><button class="btn" onclick="runSql()">▶ Run</button><span class="muted" id="sqlmsg"></span></div>\n  <div id="sqlres"></div>`;fillSel();\n}\nfunction fillSel(){const t=$(\'#tsel\').value;$(\'#sqlq\').value=`SELECT * FROM "${t}" LIMIT 200;`;}\nasync function runSql(){const sql=$(\'#sqlq\').value.trim();const msg=$(\'#sqlmsg\');msg.textContent=\'running…\';\n const d=await api(\'/api/sql\',{method:\'POST\',headers:{\'Content-Type\':\'application/json\'},body:JSON.stringify({file:SQL_CUR.file,sql})});\n if(d.error){msg.innerHTML=`<span style="color:var(--red)">${esc(d.error)}</span>`;$(\'#sqlres\').innerHTML=\'\';return;}\n msg.textContent=`${d.rows.length} rows${d.truncated?\' (truncated at 2000)\':\'\'}`;\n $(\'#sqlres\').innerHTML=gridHtml(d.columns,d.rows);\n}\n\nfunction device(m){const di=OV.device_info||{};\n m.innerHTML=`<h1>DEVICE &amp; ACCOUNTS</h1><p class="sub">Identifiers recovered with source provenance</p>\n  <div class="panel"><h2>Identifiers</h2><div class="body">${deviceKV(di)}</div></div>`;}\nfunction secrets(m){const s=OV.secrets||{};\n const kc=s.keychain||[], ks=s.keystore||[], items=s.items||[];\n let h=`<h1>KEYCHAIN / KEYSTORE</h1><p class="sub">Credential stores located${kc.length?` · ${kc.length} keychain entries`:\'\'}${ks.length?` · ${ks.length} keystore blobs`:\'\'}</p>`;\n if(s.aux_error) h+=`<div class="note">${esc(s.aux_error)}</div>`;\n if(kc.length){\n   h+=`<div class="panel"><h2>iOS Keychain${s.keychain_source?\' · \'+esc(s.keychain_source.split(/[\\\\/]/).pop()):\'\'}</h2><div class="body" style="padding:0">\n   <div style="max-height:62vh;overflow:auto"><table class="grid"><thead><tr><th>Class</th><th>Service</th><th>Account</th><th>Value</th><th>Access Group</th><th>Modified</th></tr></thead><tbody>`;\n   kc.forEach(e=>{h+=`<tr><td>${esc(e.class)}</td><td class="mono">${esc(e.service)}</td><td class="mono">${esc(e.account)}</td><td class="wrap" style="color:var(--g)">${esc(e.value)}</td><td class="mono muted">${esc(e.access_group)}</td><td class="muted">${esc(e.modified)}</td></tr>`;});\n   h+=\'</tbody></table></div></div></div>\';\n }\n if(ks.length){\n   h+=`<div class="panel"><h2>Android Keystore${s.keystore_source?\' · \'+esc(s.keystore_source.split(/[\\\\/]/).pop()):\'\'}</h2><div class="body" style="padding:0">\n   <div style="max-height:50vh;overflow:auto"><table class="grid"><thead><tr><th>Alias / blob</th><th>Path</th><th>Size</th><th>Note</th></tr></thead><tbody>`;\n   ks.forEach(e=>{h+=`<tr><td class="mono">${esc(e.alias)}</td><td class="mono muted">${esc(e.path)}</td><td>${esc(e.size)}</td><td class="muted">${esc(e.note)}</td></tr>`;});\n   h+=\'</tbody></table></div></div></div>\';\n }\n if(items.length){\n   h+=\'<div class="panel"><h2>Located credential stores</h2><div class="body"><table class="grid"><thead><tr><th>Kind</th><th>Path</th><th>Status</th></tr></thead><tbody>\';\n   items.forEach(i=>{h+=`<tr><td>${esc(i.kind)}</td><td class="mono muted">${esc(i.path||\'\')}</td><td>${esc(i.status||\'\')}</td></tr>`;});\n   h+=\'</tbody></table></div></div>\';\n }\n if(!kc.length&&!ks.length&&!items.length) h+=\'<div class="loading">No keychain/keystore artifacts located. For a Full File System extraction, add a keychain/keystore file in the Source tab.</div>\';\n m.innerHTML=h;}\n\nfunction source(m){\n const empty=!!(OV&&OV.empty);\n m.innerHTML=`<h1>SOURCE</h1><p class="sub">Point Igor at an extraction — a folder, a .zip or .tar full-file-system (iOS or Android). Large archives are read directly from their index; Igor never unzips the whole thing.</p>\n ${empty?\'<div class="note">No source loaded yet. Paste a path below to begin.</div>\':\'\'}\n <div class="panel"><h2>Add / change source</h2><div class="body">\n   <div class="muted" style="margin-bottom:8px">Full path on this machine — spaces are fine, no quotes needed.</div>\n   <div class="flex" style="margin-bottom:8px;flex-wrap:wrap">\n     <input id="srcpath" style="flex:1;min-width:360px" spellcheck="false" placeholder="Browse… or paste a path to a folder / .zip / .tar" value="${esc((OV&&OV.source)||\'\')}" onkeydown="if(event.key===\'Enter\')runScan()">\n     <button class="btn" onclick="openBrowse(\'srcpath\',\'source\')">📂 Browse…</button>\n     <select id="srcplat" onchange="auxLabel()"><option value="">Auto-detect</option><option value="ios">iOS</option><option value="android">Android</option></select>\n     <button class="btn" onclick="runScan()">Load</button>\n   </div>\n   <div class="flex" style="margin-bottom:10px;flex-wrap:wrap">\n     <span class="muted" id="auxlbl" style="min-width:150px;font-size:12px">🔑 Keychain / Keystore <span style="opacity:.7">(optional, FFS only)</span></span>\n     <input id="srcaux" style="flex:1;min-width:320px" spellcheck="false" placeholder="iOS FFS → keychain .plist / passwords.txt   ·   Android FFS → keystore .zip" onkeydown="if(event.key===\'Enter\')runScan()">\n     <button class="btn" onclick="openBrowse(\'srcaux\',\'aux\')">📂 Browse…</button>\n   </div>\n   <div class="muted" style="font-size:11px;margin-bottom:8px">Add a decrypted <b>keychain</b> (iOS) or <b>keystore</b> (Android) alongside a Full File System extraction to recover stored credentials. Logical extractions &amp; backups don\'t need this.</div>\n   <div id="scanmsg" class="muted"></div>\n   <pre class="dump" id="scanlog" style="display:none;max-height:42vh;margin-top:10px"></pre>\n </div></div>\n <div class="panel"><h2>Accepted sources</h2><div class="body muted" style="line-height:1.9">\n   • iOS / Android <b>full file system</b> or logical extraction — as a folder or a <b>.zip / .tar(.gz)</b><br>\n   • iOS iTunes/Finder <b>backup</b> folder (resolved via Manifest.db)<br>\n   • Huge FFS zips (30–40 GB) are fine — only the catalog files are read out of the archive\n </div></div>`;\n}\nfunction auxLabel(){const p=$(\'#srcplat\')&&$(\'#srcplat\').value;const l=$(\'#auxlbl\');if(!l)return;\n l.innerHTML = p===\'android\' ? \'🔑 Keystore <span style="opacity:.7">(optional, FFS only)</span>\' : (p===\'ios\' ? \'🔑 Keychain <span style="opacity:.7">(optional, FFS only)</span>\' : \'🔑 Keychain / Keystore <span style="opacity:.7">(optional, FFS only)</span>\');}\nasync function runScan(){\n const path=$(\'#srcpath\').value.trim(); const platform=$(\'#srcplat\').value;\n const aux=($(\'#srcaux\')&&$(\'#srcaux\').value.trim())||\'\';\n const msg=$(\'#scanmsg\'), logel=$(\'#scanlog\');\n if(!path){msg.innerHTML=\'<span style="color:var(--red)">Enter a path.</span>\';return;}\n msg.innerHTML=\'<span class="g">⏳ Scanning — reading the archive index and extracting catalog files (no full unzip). A few seconds for large zips…</span>\';\n logel.style.display=\'none\';\n let d; try{ d=await api(\'/api/scan\',{method:\'POST\',headers:{\'Content-Type\':\'application/json\'},body:JSON.stringify({path,platform,aux})}); }\n catch(e){ msg.innerHTML=\'<span style="color:var(--red)">Request failed: \'+esc(e)+\'</span>\'; return; }\n if(d.log&&d.log.length){logel.style.display=\'block\';logel.textContent=d.log.join(\'\\n\')+(d.trace?(\'\\n\\n\'+d.trace):\'\');}\n if(d.error){msg.innerHTML=`<span style="color:var(--red)">${esc(d.error)}</span>`;return;}\n msg.innerHTML=`<span class="g">✓ Loaded — ${d.counts.apps} apps, ${d.counts.artifacts} artifacts.</span>`;\n OV=await api(\'/api/overview\'); bootBar(); renderNav(); setTimeout(()=>go(\'dash\'),500);\n}\nfunction bootBar(){\n const di=OV.device_info||{};\n $(\'#devbar\').innerHTML=OV.empty?\'<span class="muted">No source loaded</span>\':`<b>${esc(pick(di,\'Device name\',\'Device Name\',\'Product Name\')||\'Device\')}</b> · ${esc(pick(di,\'Model (ProductType)\',\'Model\',\'Product Type\',\'Manufacturer\')||(OV.platform||\'\').toUpperCase())}`;\n $(\'#hstat\').innerHTML=`<div><b>${OV.counts.apps}</b>apps</div><div><b>${OV.counts.convos}</b>chats</div><div><b>${OV.counts.media}</b>media</div><div><b>${OV.counts.dbs}</b>dbs</div>`;\n $(\'#pex\').className=\'pill\'+(OV.tools&&OV.tools.exiftool?\' on\':\'\');$(\'#pvl\').className=\'pill\'+(OV.tools&&OV.tools.vlc?\' on\':\'\');\n $(\'#froot\').textContent=OV.root||\'\';\n}\n\n\n// ---- local file browser (server-side; Igor runs on this machine) ----\nlet BROWSE={target:null,mode:\'source\'};\nconst _ja=x=>"\'"+String(x).replace(/\\\\/g,\'\\\\\\\\\').replace(/\'/g,"\\\\\'")+"\'";\nfunction openBrowse(target,mode){BROWSE={target,mode};const cur=(document.getElementById(target)&&document.getElementById(target).value)||\'\';browseGo(cur&&mode===\'source\'?cur.replace(/[\\\\/][^\\\\/]*$/,\'\'):\'\');}\nasync function browseGo(path){\n const d=await api(\'/api/browse?path=\'+enc(path));\n if(d.error){ $(\'#mbox\').innerHTML=\'<span class="x" onclick="closeModal()">✕</span><div class="note">\'+esc(d.error)+\'</div><button class="btn sm" onclick="browseGo(\\\'\\\')">Back to drives</button>\'; $(\'#modal\').classList.add(\'on\'); return; }\n let h=\'<span class="x" onclick="closeModal()">✕</span><h3 class="g" style="margin:0 0 6px">Browse — pick \'+(BROWSE.mode===\'source\'?\'an extraction (folder, .zip or .tar)\':\'a keychain / keystore file\')+\'</h3>\';\n h+=\'<div class="mono muted" style="margin-bottom:8px;word-break:break-all">\'+esc(d.cwd||\'This PC — select a drive\')+\'</div>\';\n h+=\'<div class="flex" style="margin-bottom:8px">\';\n if(d.parent!==null&&d.parent!==undefined) h+=\'<button class="btn sm" onclick="browseGo(\'+_ja(d.parent)+\')">⬆ Up</button>\';\n if(BROWSE.mode===\'source\'&&d.cwd) h+=\'<button class="btn sm" onclick="pickBrowse(\'+_ja(d.cwd)+\')">✓ Use this folder</button>\';\n h+=\'<button class="btn sm ghost" onclick="browseGo(\\\'\\\')">Drives</button></div>\';\n h+=\'<div style="max-height:52vh;overflow:auto;border:1px solid var(--line);border-radius:8px">\';\n (d.entries||[]).forEach(e=>{\n   const selectable = BROWSE.mode===\'aux\' ? !e.dir : (e.dir||e.archive);\n   const act = e.dir ? (\'browseGo(\'+_ja(e.path)+\')\') : (selectable ? (\'pickBrowse(\'+_ja(e.path)+\')\') : \'\');\n   const ic = e.dir?\'📁\':(e.archive?\'🗜️\':\'📄\');\n   h+=\'<div class="litem" \'+(act?(\'onclick="\'+act+\'" style="cursor:pointer"\'):\'style="opacity:.45;cursor:default"\')+\'>\'+\n      \'<div class="flex" style="justify-content:space-between"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">\'+ic+\' \'+esc(e.name)+(e.dir?\'  ›\':\'\')+\'</span>\'+\n      (e.size!=null?\'<span class="muted" style="font-size:11px;white-space:nowrap">\'+fmtSize(e.size)+\'</span>\':\'\')+\'</div></div>\';\n });\n if(!d.entries||!d.entries.length) h+=\'<div class="loading">\'+esc(d.note||\'(empty)\')+\'</div>\';\n h+=\'</div>\';\n $(\'#mbox\').innerHTML=h;$(\'#modal\').classList.add(\'on\');\n}\nfunction pickBrowse(path){const t=document.getElementById(BROWSE.target);if(t)t.value=path;closeModal();if(BROWSE.target===\'srcpath\'){const msg=$(\'#scanmsg\');if(msg)msg.innerHTML=\'<span class="muted">Selected — press Load to scan.</span>\';}}\n\n(async function boot(){\n OV=await api(\'/api/overview\');\n bootBar(); renderNav();\n go(OV.empty?\'source\':\'dash\');\n})();\n</script></body></html>\n'
