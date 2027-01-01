"""File tree browsing of any evidence, read-only.

Node ids are opaque strings handed to the UI:
  folder / zip / tar / 7z / iOS backup : the path inside the evidence ("" = root)
  disk image (via The Sleuth Kit)      : "" = volume list, "v<offset>" = volume root, "v<offset>:<inode>"
"""
from __future__ import annotations

import hashlib
import io
import json
import mimetypes
import os
import plistlib
import re
import shutil
import sqlite3
import subprocess
import tarfile
import threading
import zipfile
from pathlib import Path

from . import tools
from .config import IS_WINDOWS

NOWIN = 0x08000000 if IS_WINDOWS else 0
_INDEX: dict[str, dict] = {}       # evidence path -> {"dirs": {dir: {name: entry}}, ...}
_LOCK = threading.Lock()


class FsError(Exception):
    pass


# ----------------------------------------------------------------------------- archive indexes
def _add(index, path, entry):
    path = path.replace("\\", "/").strip("/")
    if not path:
        return
    parts = path.split("/")
    for i in range(len(parts) - 1):
        d = "/".join(parts[:i])
        index.setdefault(d, {}).setdefault(parts[i], {"name": parts[i], "dir": True})
    d = "/".join(parts[:-1])
    if entry.get("dir"):
        index.setdefault(path, {})
        index.setdefault(d, {}).setdefault(parts[-1], {"name": parts[-1], "dir": True})
    else:
        index.setdefault(d, {})[parts[-1]] = {"name": parts[-1], **entry}


def _index(ev: dict) -> dict:
    key = ev["path"]
    with _LOCK:
        if key in _INDEX:
            return _INDEX[key]
    p = Path(ev["path"])
    idx: dict = {"": {}}
    kind = ev.get("kind")
    if ev["type"] == "ios_backup" and p.is_dir():
        mdb = p / "Manifest.db"
        if not mdb.exists():
            raise FsError("This backup has no Manifest.db (old format); browse its folder instead.")
        try:
            con = sqlite3.connect(f"file:{mdb.as_posix()}?mode=ro", uri=True)
            rows = con.execute("SELECT fileID, domain, relativePath, flags FROM Files").fetchall()
            con.close()
        except sqlite3.DatabaseError:
            raise FsError("Manifest.db is encrypted. Decrypt the backup (iLEAPP with the password) to browse it.")
        for fid, dom, rel, flags in rows:
            lp = f"{dom}/{rel}" if rel else dom
            if flags == 2:
                _add(idx, lp, {"dir": True})
            elif flags == 1:
                real = p / fid[:2] / fid
                if not real.exists():
                    real = p / fid
                try:
                    st = real.stat()
                    _add(idx, lp, {"size": st.st_size, "mtime": st.st_mtime, "real": str(real)})
                except OSError:
                    _add(idx, lp, {"size": None, "missing": True})
        res = {"dirs": idx, "mode": "backup"}
    elif kind in ("zip", "ufdr") or (p.is_file() and zipfile.is_zipfile(p)):
        with zipfile.ZipFile(p) as z:
            for info in z.infolist():
                import datetime as _dt
                try:
                    mt = _dt.datetime(*info.date_time).timestamp()
                except Exception:
                    mt = None
                _add(idx, info.filename, {"dir": info.is_dir(), "size": info.file_size, "mtime": mt})
        res = {"dirs": idx, "mode": "zip"}
    elif kind in ("tar", "gz") or (p.is_file() and tarfile.is_tarfile(p)):
        cache = None
        with tarfile.open(p, "r:*") as t:
            for m in t:
                if m.isdir():
                    _add(idx, m.name, {"dir": True})
                elif m.isfile():
                    _add(idx, m.name, {"size": m.size, "mtime": m.mtime, "offset": m.offset_data})
        res = {"dirs": idx, "mode": "tar", "plain": p.suffix.lower() == ".tar"}
    elif kind == "7z" or p.suffix.lower() == ".7z":
        try:
            import py7zr
        except ImportError:
            raise FsError("7z browsing needs py7zr.")
        with py7zr.SevenZipFile(p, "r") as z:
            for i in z.list():
                _add(idx, i.filename, {"dir": i.is_directory, "size": i.uncompressed,
                                       "mtime": i.creationtime.timestamp() if i.creationtime else None})
        res = {"dirs": idx, "mode": "7z"}
    else:
        raise FsError("unsupported")
    with _LOCK:
        _INDEX[key] = res
    return res


# ----------------------------------------------------------------------------- Sleuth Kit for images
def _tsk(name: str) -> str:
    info = tools.resolve("sleuthkit")
    if not info["installed"]:
        raise FsError("Install The Sleuth Kit (Tools page) to browse disk images.")
    exe = Path(info["path"]).with_name(name + (".exe" if IS_WINDOWS else ""))
    return str(exe)


def _run(argv, timeout=120) -> str:
    p = subprocess.run(argv, capture_output=True, timeout=timeout, creationflags=NOWIN)
    out = p.stdout.decode("utf-8", "replace")
    if p.returncode and not out.strip():
        raise FsError(p.stderr.decode("utf-8", "replace").strip()[:500] or f"{Path(argv[0]).name} failed")
    return out


def _volumes(img: str) -> list[dict]:
    try:
        out = _run([_tsk("mmls"), img])
    except FsError:
        out = ""
    vols = []
    for line in out.splitlines():
        m = re.match(r"\s*(\d+):\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)", line)
        if not m:
            continue
        slot, start, length, desc = m.group(2), int(m.group(3)), int(m.group(5)), m.group(6).strip()
        # accept both MBR (slot like "00:00") and GPT (slot like "000"/"Meta"/"-------") layouts
        if slot.lower() == "meta" or set(slot) <= {"-"}:
            continue
        if length <= 1 or desc.lower().startswith(("unallocated", "primary table", "safety table",
                                                   "gpt header", "partition table", "extended")):
            continue
        vols.append({"offset": start, "length": length, "desc": desc})
    return vols or [{"offset": 0, "length": None, "desc": "File system"}]


FLS_RE = re.compile(r"^(\S)/(\S)\s+(\*\s+)?([\d\-]+)(\(realloc\))?:\t(.*)$")


def _fls(img: str, off: int, inode: str | None) -> list[dict]:
    argv = [_tsk("fls"), "-o", str(off), "-l", img]
    if inode:
        argv.append(inode.split("-")[0])
    out = _run(argv)
    ents = []
    for line in out.splitlines():
        parts = line.split("\t")
        m = FLS_RE.match(parts[0] + "\t" + (parts[1] if len(parts) > 1 else ""))
        if not m:
            continue
        name = m.group(6)
        if name in (".", ".."):
            continue
        typ, deleted, ino = m.group(2), bool(m.group(3)), m.group(4)
        size, mtime = None, None
        if len(parts) >= 7:
            mtime = parts[2].strip()
            try:
                size = int(parts[6])
            except (ValueError, IndexError):
                size = None
        ents.append({"name": name, "dir": typ in ("d", "V"), "node": f"v{off}:{ino}", "deleted": deleted, "size": size,
                     "mtime_text": mtime, "inode": ino})
    return ents


# ----------------------------------------------------------------------------- public API
def listdir(ev: dict, node: str) -> list[dict]:
    p = Path(ev["path"])
    if ev.get("kind") == "image":
        if ev["type"] == "logical_image":
            raise FsError("AD1/L01 logical images can't be browsed here; open them in FTK Imager.")
        if not node:
            return [{"name": f"Volume @ sector {v['offset']} — {v['desc']}", "dir": True, "node": f"v{v['offset']}",
                     "size": (v["length"] or 0) * 512 or None} for v in _volumes(str(p))]
        off, _, ino = node[1:].partition(":")
        return sorted(_fls(str(p), int(off), ino or None), key=lambda e: (not e["dir"], e["name"].lower()))
    if p.is_dir() and ev["type"] != "ios_backup":
        base = (p / node) if node else p
        if not _inside(base, p):
            raise FsError("outside evidence")
        ents = []
        try:
            it = list(os.scandir(base))
        except OSError as e:
            raise FsError(str(e))
        for d in it:
            try:
                st = d.stat(follow_symlinks=False)
            except OSError:
                continue
            rel = f"{node}/{d.name}" if node else d.name
            ents.append({"name": d.name, "dir": d.is_dir(follow_symlinks=False), "node": rel,
                         "size": None if d.is_dir() else st.st_size, "mtime": st.st_mtime})
        return sorted(ents, key=lambda e: (not e["dir"], e["name"].lower()))
    if p.is_file() and ev["type"] not in ("ios_backup",) and ev.get("kind") not in ("zip", "ufdr", "tar", "gz", "7z"):
        if node:
            raise FsError("not a folder")
        st = p.stat()
        return [{"name": p.name, "dir": False, "node": p.name, "size": st.st_size, "mtime": st.st_mtime}]
    idx = _index(ev)
    d = idx["dirs"].get(node.strip("/"), None)
    if d is None:
        raise FsError("folder not found")
    out = []
    for name, e in d.items():
        rel = f"{node}/{name}" if node else name
        out.append({"name": name, "dir": bool(e.get("dir")), "node": rel, "size": e.get("size"),
                    "mtime": e.get("mtime"), "missing": e.get("missing", False)})
    return sorted(out, key=lambda e: (not e["dir"], e["name"].lower()))


def _inside(p: Path, root: Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def materialize(case, ev: dict, node: str) -> Path:
    """Return a local path to the bytes of a file node (copying into the case cache if needed)."""
    p = Path(ev["path"])
    if ev.get("kind") == "image":
        off, _, ino = node[1:].partition(":")
        if not ino:
            raise FsError("not a file")
        dest = case.root / "cache" / "fs" / ev["id"] / f"{off}_{ino.replace(':', '_')}"
        if not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            tmp = dest.with_suffix(".part")
            with open(tmp, "wb") as f:
                r = subprocess.run([_tsk("icat"), "-o", off, str(p), ino], stdout=f, stderr=subprocess.PIPE,
                                   creationflags=NOWIN, timeout=3600)
            if r.returncode:
                tmp.unlink(missing_ok=True)
                raise FsError(r.stderr.decode("utf-8", "replace")[:300] or "icat failed")
            os.replace(tmp, dest)
        return dest
    if p.is_dir() and ev["type"] != "ios_backup":
        f = p / node
        if not _inside(f, p) or not f.is_file():
            raise FsError("not a file")
        return f
    if p.is_file() and ev.get("kind") not in ("zip", "ufdr", "tar", "gz", "7z") and ev["type"] != "ios_backup":
        return p
    idx = _index(ev)
    parent, _, name = node.strip("/").rpartition("/")
    e = idx["dirs"].get(parent, {}).get(name)
    if not e or e.get("dir"):
        raise FsError("not a file")
    if e.get("real"):
        return Path(e["real"])
    h = hashlib.sha1(f"{ev['path']}|{node}".encode("utf-8", "replace")).hexdigest()
    dest = case.root / "cache" / "fs" / ev["id"] / h[:2] / (h + Path(name).suffix[:12])
    if dest.exists() and (e.get("size") is None or dest.stat().st_size == e["size"]):
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    mode = idx["mode"]
    with open(tmp, "wb") as out:
        if mode == "zip":
            with zipfile.ZipFile(p) as z:
                member = next((i for i in z.infolist() if i.filename.strip("/") == node.strip("/")), None)
                with z.open(member) as src:
                    shutil.copyfileobj(src, out, 1 << 20)
        elif mode == "tar":
            if idx.get("plain") and e.get("offset") is not None:
                with open(p, "rb") as src:
                    src.seek(e["offset"])
                    left = e["size"]
                    while left > 0:
                        b = src.read(min(1 << 20, left))
                        if not b:
                            break
                        out.write(b)
                        left -= len(b)
            else:
                with tarfile.open(p, "r:*") as t:
                    m = next((m for m in t if m.name.strip("/").lstrip("./") == node.strip("/").lstrip("./")), None)
                    if m is None:
                        raise FsError("member not found")
                    shutil.copyfileobj(t.extractfile(m), out, 1 << 20)
        elif mode == "7z":
            import py7zr
            with py7zr.SevenZipFile(p, "r") as z:
                data = z.read([node])
            out.write(next(iter(data.values())).read())
    os.replace(tmp, dest)
    return dest


TEXT_EXT = {".txt", ".log", ".csv", ".xml", ".html", ".htm", ".js", ".css", ".ini", ".cfg", ".conf", ".md", ".json",
            ".plist", ".yaml", ".yml", ".sh", ".bat", ".ps1", ".py", ".reg", ".vcf", ".ics", ".eml", ".url", ".strings"}


def sniff(head: bytes) -> str:
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if head.startswith(b"bplist00"):
        return "bplist"
    if head.startswith(b"<?xml") and b"<plist" in head[:400]:
        return "xmlplist"
    if head.startswith(b"\xff\xd8\xff") or head.startswith(b"\x89PNG") or head.startswith(b"GIF8") or \
            head[:4] == b"RIFF" and head[8:12] == b"WEBP" or head.startswith(b"BM"):
        return "image"
    if len(head) > 12 and head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"mif1", b"msf1"):
            return "image"
        if brand.startswith(b"M4A"):
            return "audio"
        return "video"
    if head.startswith((b"ID3", b"OggS", b"#!AMR", b"fLaC")) or head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "audio"
    if head.startswith(b"%PDF"):
        return "pdf"
    if head.startswith(b"PK\x03\x04"):
        return "zip"
    if head.startswith(b"regf"):
        return "registry"
    if head.startswith(b"ElfFile\x00"):
        return "evtx"
    if head.startswith(b"MZ"):
        return "exe"
    return ""


def describe(path: Path, name: str) -> dict:
    """Preview data for one file: type, hex, text, parsed plist/JSON."""
    st = path.stat()
    with open(path, "rb") as f:
        head = f.read(65536)
    kind = sniff(head)
    out = {"size": st.st_size, "kind": kind, "mime": mimetypes.guess_type(name)[0] or "",
           "hex": _hexdump(head[:2048])}
    ext = os.path.splitext(name)[1].lower()
    if kind in ("bplist", "xmlplist") or ext == ".plist":
        try:
            with open(path, "rb") as f:
                data = plistlib.load(f)
            try:                       # resolve NSKeyedArchiver and decode embedded blobs (plist/archive/JSON in <data>)
                from .plistdeep import deep
                data = deep(data)
                out["parsed_note"] = "NSKeyedArchiver resolved; embedded plist / archive / JSON blobs decoded"
            except Exception:  # noqa: BLE001
                pass
            out["parsed"] = json.dumps(data, indent=2, default=_plist_default, ensure_ascii=False)[:200000]
            out["parsed_kind"] = "plist"
        except Exception as e:
            out["parse_error"] = str(e)
    elif ext == ".json" or head.lstrip()[:1] in (b"{", b"["):
        try:
            data = json.loads(head.decode("utf-8") if st.st_size <= 65536 else path.read_text("utf-8")[:5_000_000])
            out["parsed"] = json.dumps(data, indent=2, ensure_ascii=False)[:200000]
            out["parsed_kind"] = "json"
        except Exception:
            pass
    if not kind or ext in TEXT_EXT:
        txt = head.decode("utf-8", "replace")
        printable = sum(1 for c in txt[:4000] if c.isprintable() or c in "\r\n\t")
        if txt and printable / max(1, len(txt[:4000])) > 0.85:
            out["text"] = txt
        elif head.count(b"\x00") > len(head) * 0.3:
            try:
                u = head.decode("utf-16-le", "replace")
                if sum(1 for c in u[:2000] if c.isprintable() or c in "\r\n\t") / max(1, len(u[:2000])) > 0.85:
                    out["text"] = u
            except Exception:
                pass
    if kind == "sqlite":
        try:
            con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro&immutable=1", uri=True)
            out["tables"] = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
            con.close()
        except sqlite3.Error as e:
            out["tables_error"] = str(e)
    return out


def _plist_default(o):
    if isinstance(o, bytes):
        return o.hex() if len(o) <= 256 else f"<{len(o)} bytes> " + o[:64].hex()
    if isinstance(o, plistlib.UID):
        return f"UID({o.data})"
    return str(o)


def _hexdump(b: bytes) -> str:
    lines = []
    for i in range(0, len(b), 16):
        chunk = b[i:i + 16]
        hx = " ".join(f"{x:02x}" for x in chunk)
        asc = "".join(chr(x) if 32 <= x < 127 else "." for x in chunk)
        lines.append(f"{i:08x}  {hx:<47}  {asc}")
    return "\n".join(lines)


def file_hashes(path: Path) -> dict:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def search_names(ev: dict, q: str, limit=500) -> list[dict]:
    """Find files by name inside indexed archives / folders."""
    ql = q.lower()
    out = []
    p = Path(ev["path"])
    if ev.get("kind") == "image":
        return []
    if p.is_dir() and ev["type"] != "ios_backup":
        for dp, dn, fn in os.walk(p):
            for n in fn + dn:
                if ql in n.lower():
                    rel = os.path.relpath(os.path.join(dp, n), p).replace("\\", "/")
                    out.append({"name": n, "node": rel, "dir": n in dn})
                    if len(out) >= limit:
                        return out
        return out
    try:
        idx = _index(ev)
    except FsError:
        return []
    for d, ents in idx["dirs"].items():
        for n, e in ents.items():
            if ql in n.lower():
                out.append({"name": n, "node": f"{d}/{n}" if d else n, "dir": bool(e.get("dir"))})
                if len(out) >= limit:
                    return out
    return out
