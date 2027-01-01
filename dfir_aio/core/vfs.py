"""Read-only access to files inside evidence without extracting it first.

Supports folders, zip/UFDR, tar(.gz/.bz2/.xz), 7z (if py7zr is installed),
iOS backups (hashed names mapped back to real paths via Manifest.db) and single files.
Disk images are handled by the dissect / LEAPP / GLEAPP tools instead.
"""
from __future__ import annotations

import hashlib
import io
import os
import shutil
import sqlite3
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator


@dataclass
class Entry:
    path: str                     # logical path shown to the examiner
    size: int
    mtime: float | None
    open: Callable[[], io.BufferedIOBase]
    real: str | None = None       # real on-disk path when there is one


class UnsupportedEvidence(Exception):
    pass


def iter_entries(evidence_path: str, kind: str, etype: str) -> Iterator[Entry]:
    p = Path(evidence_path)
    if etype == "ios_backup" and p.is_dir():
        yield from _iter_ios_backup(p)
    elif kind == "dir" or p.is_dir():
        yield from _iter_dir(p)
    elif kind in ("zip", "ufdr") or (p.is_file() and zipfile.is_zipfile(p)):
        yield from _iter_zip(p)
    elif kind in ("tar", "gz") or (p.is_file() and _safe_is_tar(p)):
        yield from _iter_tar(p)
    elif kind == "7z" or p.suffix.lower() == ".7z":
        yield from _iter_7z(p)
    elif kind == "image":
        raise UnsupportedEvidence(
            "Disk images can't be read directly by this module. Run 'Extract files (dissect)' on the image "
            "first; the extracted folder is added as new evidence you can run this module on.")
    elif p.is_file():
        st = p.stat()
        yield Entry(p.name, st.st_size, st.st_mtime, lambda: open(p, "rb"), str(p))
    else:
        raise UnsupportedEvidence(f"Unsupported evidence: {p}")


def _safe_is_tar(p: Path) -> bool:
    try:
        return tarfile.is_tarfile(p)
    except Exception:
        return False


def _iter_dir(root: Path) -> Iterator[Entry]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for f in sorted(filenames):
            fp = os.path.join(dirpath, f)
            if os.path.islink(fp):
                continue
            try:
                st = os.stat(fp)
            except OSError:
                continue
            rel = os.path.relpath(fp, root).replace("\\", "/")
            yield Entry(rel, st.st_size, st.st_mtime, (lambda fp=fp: open(fp, "rb")), fp)


def _iter_zip(p: Path) -> Iterator[Entry]:
    with zipfile.ZipFile(p) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            import datetime as _dt
            try:
                mt = _dt.datetime(*info.date_time).timestamp()
            except Exception:
                mt = None
            yield Entry(info.filename, info.file_size, mt, (lambda info=info: z.open(info)))


def _iter_tar(p: Path) -> Iterator[Entry]:
    # Streaming mode: each entry's opener is only valid while that entry is current.
    with tarfile.open(p, "r|*") as t:
        for m in t:
            if not m.isfile():
                continue
            f = t.extractfile(m)
            if f is None:
                continue
            yield Entry(m.name, m.size, float(m.mtime), (lambda f=f: f))


def _iter_7z(p: Path) -> Iterator[Entry]:
    try:
        import py7zr
    except ImportError:
        raise UnsupportedEvidence("7z support needs the py7zr package (installed with the app).")
    with py7zr.SevenZipFile(p, "r") as z:
        names = [i.filename for i in z.list() if not i.is_directory]
    # read in batches to limit memory
    for i in range(0, len(names), 200):
        batch = names[i:i + 200]
        with py7zr.SevenZipFile(p, "r") as z:
            data = z.read(batch)
        for name, bio in data.items():
            raw = bio.read()
            yield Entry(name, len(raw), None, (lambda raw=raw: io.BytesIO(raw)))


def _iter_ios_backup(root: Path) -> Iterator[Entry]:
    mdb = root / "Manifest.db"
    if not mdb.exists():
        raise UnsupportedEvidence("Old-style (Manifest.mbdb) backup: use iLEAPP for this one.")
    try:
        con = sqlite3.connect(f"file:{mdb}?mode=ro", uri=True)
        rows = con.execute("SELECT fileID, domain, relativePath FROM Files WHERE flags=1").fetchall()
        con.close()
    except sqlite3.DatabaseError:
        raise UnsupportedEvidence("Manifest.db is encrypted. Run iLEAPP with the backup password instead.")
    for fid, domain, rel in rows:
        fp = root / fid[:2] / fid
        if not fp.exists():
            fp = root / fid
            if not fp.exists():
                continue
        st = fp.stat()
        yield Entry(f"{domain}/{rel}", st.st_size, st.st_mtime, (lambda fp=fp: open(fp, "rb")), str(fp))


def materialize(entry: Entry, cache: Path) -> str:
    """Return an on-disk path for an entry, extracting it into the cache if needed."""
    if entry.real:
        return entry.real
    h = hashlib.sha1(entry.path.encode("utf-8", "replace")).hexdigest()[:16]
    ext = os.path.splitext(entry.path)[1][:10]
    dest = cache / "extract" / h[:2] / f"{h}{ext}"
    if dest.exists() and dest.stat().st_size == entry.size:
        return str(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with entry.open() as src, open(tmp, "wb") as dst:
        shutil.copyfileobj(src, dst, 1024 * 1024)
    os.replace(tmp, dest)
    return str(dest)
