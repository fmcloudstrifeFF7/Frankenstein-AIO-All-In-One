"""Build the case file catalog for one evidence item: every file, typed by its content signature
(not its extension), grouped into categories, extension mismatches flagged, deleted entries kept,
optionally hashed. Results go to <case>/catalog.db (table files), which drives File Types,
Deleted & Carved, the media set for GLEAPP / photo scan, and OCR.

    python catalog_run.py --db CATALOG.DB --evidence PATH --ev-id E001 --kind dir --etype ios_ffs
                          [--hash] [--tsk-bin DIR] [--sniff-all]
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import os
import re
import sqlite3
import subprocess
import sys
import time
import zipfile
import io
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import entries  # noqa: E402

NOWIN = 0x08000000 if os.name == "nt" else 0
HEAD = 8192

# ------------------------------------------------------------------------------------ signatures
# (category, type label, mime)
CATS = ["Pictures", "Videos", "Audio", "Documents", "Plists, JSON & XML", "Databases", "Archives", "Executables", "E-mail",
        "Configuration", "Text & logs", "Encrypted", "System artifacts", "Other"]
PJX = "Plists, JSON & XML"
DOC_EXT = {".pdf": "PDF", ".doc": "Word (DOC)", ".docx": "Word (DOCX)", ".docm": "Word (DOCM)", ".dot": "Word (DOT)",
           ".dotx": "Word (DOTX)", ".xls": "Excel (XLS)", ".xlsx": "Excel (XLSX)", ".xlsm": "Excel (XLSM)",
           ".xlsb": "Excel (XLSB)", ".ppt": "PowerPoint (PPT)", ".pptx": "PowerPoint (PPTX)", ".pptm": "PowerPoint (PPTM)",
           ".pps": "PowerPoint (PPS)", ".ppsx": "PowerPoint (PPSX)", ".csv": "CSV", ".tsv": "CSV (tab-separated)",
           ".odt": "ODT", ".ods": "ODS", ".odp": "ODP", ".rtf": "RTF", ".pages": "Pages", ".numbers": "Numbers",
           ".key": "Keynote", ".epub": "EPUB"}

EXT_TYPES = {
    # ext: (category, type)
    **{e: ("Pictures", e[1:].upper()) for e in (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tif", ".tiff",
                                                ".heic", ".heif", ".avif", ".dng", ".cr2", ".nef", ".arw", ".ico", ".svg")},
    **{e: ("Videos", e[1:].upper()) for e in (".mp4", ".mov", ".m4v", ".3gp", ".3g2", ".avi", ".mkv", ".webm", ".wmv",
                                              ".mpg", ".mpeg", ".flv", ".ts", ".mts")},
    **{e: ("Audio", e[1:].upper()) for e in (".mp3", ".m4a", ".aac", ".wav", ".amr", ".opus", ".ogg", ".caf", ".flac",
                                             ".wma", ".awb", ".m4r")},
    **{e: ("Documents", t) for e, t in DOC_EXT.items()},
    **{e: ("Databases", "SQLite") for e in (".db", ".sqlite", ".sqlite3", ".sqlitedb", ".storedata")},
    **{e: ("Archives", e[1:].upper()) for e in (".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab",
                                                ".iso", ".apk", ".ipa", ".jar")},
    **{e: ("Executables", e[1:].upper()) for e in (".exe", ".dll", ".sys", ".scr", ".com", ".msi", ".so", ".dylib",
                                                   ".elf", ".bat", ".ps1", ".vbs", ".lnk")},
    **{e: ("E-mail", e[1:].upper()) for e in (".pst", ".ost", ".mbox", ".msg", ".eml", ".emlx")},
    ".plist": (PJX, "Plist"), ".json": (PJX, "JSON"), ".jsonl": (PJX, "JSON lines"), ".geojson": (PJX, "JSON"),
    ".xml": (PJX, "XML"),
    **{e: ("Configuration", e[1:].upper()) for e in (".ini", ".cfg", ".conf", ".yaml", ".yml")},
    **{e: ("Text & logs", e[1:].upper()) for e in (".txt", ".log", ".md", ".html", ".htm")},
    **{e: ("System artifacts", e[1:].upper()) for e in (".evtx", ".pf", ".dat", ".hve", ".etl", ".lnk")},
}


def _ftyp(head: bytes):
    brand = head[8:12]
    if brand in (b"heic", b"heix", b"hevc", b"mif1", b"msf1", b"heim", b"heis"):
        return "Pictures", "HEIC", "image/heic"
    if brand in (b"avif", b"avis"):
        return "Pictures", "AVIF", "image/avif"
    if brand.startswith(b"M4A") or brand == b"M4B ":
        return "Audio", "M4A", "audio/mp4"
    if brand == b"qt  ":
        return "Videos", "MOV", "video/quicktime"
    if brand.startswith(b"3g"):
        return "Videos", "3GP", "video/3gpp"
    return "Videos", "MP4", "video/mp4"


def _zip_kind(head: bytes, opener):
    """Tell Office/ODF/APK/IPA/plain ZIP apart by member names."""
    names = []
    try:
        with opener() as f:
            data = f.read(4 << 20)
        try:
            names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        except zipfile.BadZipFile:
            names = re.findall(rb"PK\x03\x04.{26}", data)
            names = [re.sub(rb"[^\x20-\x7e]", b"", n).decode() for n in names]
    except Exception:
        pass
    j = " ".join(names[:400])
    if "word/document.xml" in j or "word/" in j:
        return "Documents", "Word (DOCX)", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    if "xl/workbook.xml" in j or "xl/" in j:
        return "Documents", "Excel (XLSX)", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    if "ppt/" in j:
        return "Documents", "PowerPoint (PPTX)", "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    if "AndroidManifest.xml" in j:
        return "Archives", "APK", "application/vnd.android.package-archive"
    if "Payload/" in j:
        return "Archives", "IPA", "application/octet-stream"
    if b"mimetypeapplication/vnd.oasis.opendocument" in head[:200]:
        return "Documents", "ODF", "application/vnd.oasis.opendocument"
    if "META-INF/MANIFEST.MF" in j:
        return "Archives", "JAR", "application/java-archive"
    return "Archives", "ZIP", "application/zip"


def sniff(head: bytes, opener=None):
    """(category, type, mime) from the first bytes, or None when unknown."""
    h = head
    if not h:
        return None
    if h.startswith(b"\xff\xd8\xff"):
        return "Pictures", "JPEG", "image/jpeg"
    if h.startswith(b"\x89PNG\r\n\x1a\n"):
        return "Pictures", "PNG", "image/png"
    if h.startswith((b"GIF87a", b"GIF89a")):
        return "Pictures", "GIF", "image/gif"
    if h[:4] == b"RIFF" and h[8:12] == b"WEBP":
        return "Pictures", "WEBP", "image/webp"
    if h.startswith(b"BM") and len(h) > 14 and int.from_bytes(h[2:6], "little") > 54 and h[6:10] == b"\x00\x00\x00\x00":
        return "Pictures", "BMP", "image/bmp"
    if h.startswith((b"II*\x00", b"MM\x00*")):
        return "Pictures", "TIFF", "image/tiff"
    if h[:4] == b"\x00\x00\x01\x00" and len(h) > 6 and 0 < h[4] < 64:
        return "Pictures", "ICO", "image/x-icon"
    if len(h) > 12 and h[4:8] == b"ftyp":
        return _ftyp(h)
    if len(h) > 8 and h[4:8] in (b"moov", b"mdat", b"wide", b"free", b"skip"):
        return "Videos", "MOV", "video/quicktime"
    if h[:4] == b"RIFF" and h[8:12] == b"AVI ":
        return "Videos", "AVI", "video/x-msvideo"
    if h[:4] == b"RIFF" and h[8:12] == b"WAVE":
        return "Audio", "WAV", "audio/wav"
    if h.startswith(b"\x1a\x45\xdf\xa3"):
        return ("Videos", "WEBM", "video/webm") if b"webm" in h[:64] else ("Videos", "MKV", "video/x-matroska")
    if h.startswith(b"\x30\x26\xb2\x75\x8e\x66\xcf\x11"):
        return "Videos", "WMV/WMA", "video/x-ms-asf"
    if h.startswith((b"\x00\x00\x01\xba", b"\x00\x00\x01\xb3")):
        return "Videos", "MPEG", "video/mpeg"
    if h.startswith(b"FLV\x01"):
        return "Videos", "FLV", "video/x-flv"
    if h.startswith(b"ID3") or (len(h) > 1 and h[0] == 0xFF and h[1] & 0xE0 == 0xE0 and h[1] & 0x06):
        return "Audio", "MP3", "audio/mpeg"
    if h.startswith(b"OggS"):
        return "Audio", "OGG/OPUS", "audio/ogg"
    if h.startswith((b"#!AMR", b"#!AMR-WB")):
        return "Audio", "AMR", "audio/amr"
    if h.startswith(b"fLaC"):
        return "Audio", "FLAC", "audio/flac"
    if h.startswith(b"caff"):
        return "Audio", "CAF", "audio/x-caf"
    if h.startswith(b"%PDF"):
        return "Documents", "PDF", "application/pdf"
    if h.startswith(b"{\\rtf"):
        return "Documents", "RTF", "application/rtf"
    if h.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        if b"W\x00o\x00r\x00d\x00D\x00o\x00c" in h or b"Microsoft Word" in h:
            return "Documents", "Word (DOC)", "application/msword"
        if b"W\x00o\x00r\x00k\x00b\x00o\x00o\x00k" in h or b"B\x00o\x00o\x00k\x00" in h:
            return "Documents", "Excel (XLS)", "application/vnd.ms-excel"
        if b"P\x00o\x00w\x00e\x00r\x00P\x00o\x00i\x00n\x00t" in h or b"Current User" in h:
            return "Documents", "PowerPoint (PPT)", "application/vnd.ms-powerpoint"
        if b"_\x00_\x00s\x00u\x00b\x00s\x00t\x00g" in h or b"__substg" in h:
            return "E-mail", "MSG", "application/vnd.ms-outlook"
        return "Documents", "OLE (DOC/XLS/PPT/MSG)", "application/x-ole-storage"
    if h.startswith(b"PK\x03\x04"):
        return _zip_kind(h, opener) if opener else ("Archives", "ZIP", "application/zip")
    if h.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "Archives", "7Z", "application/x-7z-compressed"
    if h.startswith(b"Rar!\x1a\x07"):
        return "Archives", "RAR", "application/vnd.rar"
    if h.startswith(b"\x1f\x8b"):
        return "Archives", "GZIP", "application/gzip"
    if h.startswith(b"BZh"):
        return "Archives", "BZIP2", "application/x-bzip2"
    if h.startswith(b"\xfd7zXZ\x00"):
        return "Archives", "XZ", "application/x-xz"
    if len(h) > 262 and h[257:262] == b"ustar":
        return "Archives", "TAR", "application/x-tar"
    if h.startswith(b"MSCF"):
        return "Archives", "CAB", "application/vnd.ms-cab-compressed"
    if h.startswith(b"SQLite format 3\x00"):
        return "Databases", "SQLite", "application/vnd.sqlite3"
    if h.startswith(b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7"):
        return "Databases", "SQLite WAL", "application/octet-stream"
    if h.startswith(b"\x37\x7f\x06\x82") or h.startswith(b"\x37\x7f\x06\x83"):
        return "Databases", "SQLite WAL", "application/octet-stream"
    if h.startswith(b"\xef\xcd\xab\x89"):
        return "Databases", "ESE (EDB)", "application/octet-stream"
    if h.startswith(b"MZ"):
        return "Executables", "PE (EXE/DLL)", "application/vnd.microsoft.portable-executable"
    if h.startswith(b"\x7fELF"):
        return "Executables", "ELF", "application/x-executable"
    if h[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Executables", "Mach-O", "application/x-mach-binary"
    if h.startswith(b"dex\n"):
        return "Executables", "DEX", "application/octet-stream"
    if h.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "System artifacts", "LNK", "application/x-ms-shortcut"
    if h.startswith(b"!BDN"):
        return "E-mail", "PST/OST", "application/vnd.ms-outlook"
    if h.startswith(b"From ") and b"\n" in h[:200]:
        return "E-mail", "MBOX", "application/mbox"
    if re.match(rb"(Return-Path|Received|From|Delivered-To|Message-ID|MIME-Version):", h[:40], re.I):
        return "E-mail", "EML", "message/rfc822"
    if h.startswith(b"regf"):
        return "System artifacts", "Registry hive", "application/octet-stream"
    if h.startswith(b"ElfFile\x00"):
        return "System artifacts", "EVTX", "application/octet-stream"
    if h[4:8] == b"SCCA" or h.startswith(b"MAM\x04"):
        return "System artifacts", "Prefetch", "application/octet-stream"
    if h.startswith(b"bplist00"):
        return PJX, "Plist (binary)", "application/x-bplist"
    if (h.lstrip().startswith(b"<?xml") or h.lstrip().startswith(b"<!DOCTYPE plist") or h.lstrip().startswith(b"<plist")) \
            and b"<plist" in h[:800]:
        return PJX, "Plist (XML)", "application/x-plist"
    if h.startswith(b"-FVE-FS-") or h[3:11] == b"-FVE-FS-":
        return "Encrypted", "BitLocker volume", "application/octet-stream"
    if h.startswith(b"LUKS\xba\xbe"):
        return "Encrypted", "LUKS", "application/octet-stream"
    if h.startswith(b"-----BEGIN PGP"):
        return "Encrypted", "PGP", "application/pgp-encrypted"
    s = h.lstrip()[:64].lower()
    if s.startswith((b"<!doctype html", b"<html")):
        return "Text & logs", "HTML", "text/html"
    if s.startswith(b"<?xml") or s.startswith(b"<svg"):
        return ("Pictures", "SVG", "image/svg+xml") if b"<svg" in h[:1000] else (PJX, "XML", "application/xml")
    if s[:1] in (b"{", b"[") and _texty(h) and re.match(rb'\s*[\[{]\s*(["{\[\]}0-9tfn-]|$)', h[:64]):
        return PJX, "JSON", "application/json"
    if _texty(h):
        return "Text & logs", "Text", "text/plain"
    return None


def _texty(h: bytes) -> bool:
    if not h:
        return False
    if h.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\x00" in h[:2048]:
        return False
    try:
        h[:4096].decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        if e.start > len(h[:4096]) - 4:        # cut mid-character at the end
            return True
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in h[:4096])
    return printable / max(1, len(h[:4096])) > 0.95


def by_ext(name: str):
    ext = os.path.splitext(name)[1].lower()
    t = EXT_TYPES.get(ext)
    return (t[0], t[1], "") if t else None


STRONG = {"Pictures", "Videos", "Audio", "Documents", "Archives", "Executables", "Databases", "E-mail", "Encrypted"}
LOOSE = {(PJX, "Configuration"), ("Configuration", PJX), (PJX, "Text & logs"), ("Text & logs", PJX), (PJX, "Pictures"),
         ("Documents", "Text & logs"), ("Text & logs", "Documents"), (PJX, "Documents"), ("Documents", PJX),
         ("Databases", "Configuration"), ("Configuration", "Text & logs"), ("Text & logs", "Configuration"),
         ("System artifacts", "Databases"), ("Documents", "Archives"), ("Archives", "Documents"),
         ("Executables", "Text & logs"), ("Videos", "Audio"), ("Audio", "Videos"), ("Configuration", "Databases"),
         ("Configuration", "Pictures"), ("Text & logs", "Pictures")}   # svg as .xml/.html
SKIP_SNIFF_EXT = {".dll", ".sys", ".mui", ".cat", ".manifest", ".pyc", ".pyd", ".nls", ".ttf", ".otf", ".fon", ".ax",
                  ".cpl", ".ocx", ".winmd", ".mum", ".xrm-ms", ".tlb", ".h", ".c", ".py", ".js", ".css", ".class",
                  ".lproj", ".strings", ".nib", ".car", ".png~", ".pak"}


def mismatch(name: str, sig) -> bool:
    """Extension says one thing, content another (renamed / disguised files)."""
    if not sig or sig[0] not in STRONG:
        return False
    ext = os.path.splitext(name)[1].lower()
    e = EXT_TYPES.get(ext)
    if not ext or not e:
        return True                               # a picture/document/... with no or an unrelated extension
    if e[0] == sig[0] or (e[0], sig[0]) in LOOSE:
        return False
    return True


# ------------------------------------------------------------------------------------ database
SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY, ev TEXT, node TEXT, path TEXT, name TEXT, ext TEXT, size INTEGER,
    mtime REAL, atime REAL, ctime REAL, crtime REAL, deleted INTEGER DEFAULT 0, carved INTEGER DEFAULT 0,
    category TEXT, type TEXT, mime TEXT, by_sig INTEGER, mismatch INTEGER DEFAULT 0,
    md5 TEXT, sha1 TEXT, sha256 TEXT, volume TEXT, note TEXT, UNIQUE(ev, node));
CREATE INDEX IF NOT EXISTS ix_files_cat ON files(category, type);
CREATE INDEX IF NOT EXISTS ix_files_ev ON files(ev);
CREATE INDEX IF NOT EXISTS ix_files_del ON files(deleted, carved);
CREATE INDEX IF NOT EXISTS ix_files_md5 ON files(md5);
CREATE TABLE IF NOT EXISTS runs (ev TEXT PRIMARY KEY, ts TEXT, files INTEGER, options TEXT, seconds REAL);
"""


class Writer:
    def __init__(self, db: str, ev: str):
        self.con = sqlite3.connect(db, timeout=60)
        self.con.executescript(SCHEMA)
        self.con.execute("PRAGMA journal_mode=WAL")
        self.ev = ev
        self.con.execute("DELETE FROM files WHERE ev=?", (ev,))
        self.buf, self.n, self.t = [], 0, time.time()
        self.cats: dict = {}

    def add(self, **r):
        self.buf.append((self.ev, r["node"], r["path"], r["name"], os.path.splitext(r["name"])[1].lower(), r.get("size"),
                         r.get("mtime"), r.get("atime"), r.get("ctime"), r.get("crtime"), int(bool(r.get("deleted"))),
                         int(bool(r.get("carved"))), r["category"], r["type"], r.get("mime", ""), int(bool(r.get("by_sig"))),
                         int(bool(r.get("mismatch"))), r.get("md5"), r.get("sha1"), r.get("sha256"), r.get("volume"),
                         r.get("note")))
        self.cats[r["category"]] = self.cats.get(r["category"], 0) + 1
        self.n += 1
        if len(self.buf) >= 2000:
            self.flush()
        if time.time() - self.t > 5:
            self.t = time.time()
            print(f"[catalog] {self.n:,} files  " + "  ".join(f"{k}:{v}" for k, v in sorted(self.cats.items())), flush=True)

    def flush(self):
        if self.buf:
            self.con.executemany("INSERT OR REPLACE INTO files(ev,node,path,name,ext,size,mtime,atime,ctime,crtime,deleted,"
                                 "carved,category,type,mime,by_sig,mismatch,md5,sha1,sha256,volume,note) "
                                 "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", self.buf)
            self.con.commit()
            self.buf = []

    def done(self, options: str, seconds: float):
        self.flush()
        import datetime as dt
        self.con.execute("INSERT OR REPLACE INTO runs VALUES(?,?,?,?,?)",
                         (self.ev, dt.datetime.now().isoformat(timespec="seconds"), self.n, options, seconds))
        self.con.commit()
        self.con.close()


def classify(name: str, head: bytes, opener=None):
    sig = sniff(head, opener) if head is not None else None
    ext = by_ext(name)
    if sig and sig[1] == "Text" and ext:          # plain text: the extension says which (CSV, JSON lines, log ...)
        return {"category": ext[0], "type": ext[1], "mime": sig[2], "by_sig": True, "mismatch": False}
    if sig and sig[1] == "OLE (DOC/XLS/PPT/MSG)" and ext and ext[0] == "Documents":
        return {"category": ext[0], "type": ext[1], "mime": sig[2], "by_sig": True, "mismatch": False}
    if sig:
        return {"category": sig[0], "type": sig[1], "mime": sig[2], "by_sig": True, "mismatch": mismatch(name, sig)}
    if ext:
        return {"category": ext[0], "type": ext[1], "mime": "", "by_sig": False, "mismatch": False}
    return {"category": "Other", "type": (os.path.splitext(name)[1][1:].upper() or "no extension"), "mime": "",
            "by_sig": False, "mismatch": False}


# ------------------------------------------------------------------------------------ readers
def run_logical(args, w: Writer):
    """Folders, zip/UFDR, tar, 7z and iOS backups - every file is read for its signature."""
    class A:
        evidence, kind, etype = args.evidence, args.kind, args.etype
    for e in entries(A):
        try:
            with e.open() as f:
                if args.hash:
                    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
                    head = f.read(HEAD)
                    for b in (head,):
                        md5.update(b); sha1.update(b); sha256.update(b)
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        md5.update(chunk); sha1.update(chunk); sha256.update(chunk)
                    hs = {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}
                else:
                    head, hs = f.read(HEAD), {}
        except Exception as ex:  # noqa: BLE001
            head, hs = None, {}
            note = f"unreadable: {ex}"[:200]
        else:
            note = None
        name = e.path.rsplit("/", 1)[-1]
        opener = None
        if head and head.startswith(b"PK\x03\x04"):
            streaming = args.kind in ("tar", "gz") or str(args.evidence).lower().endswith((".tar", ".tgz", ".gz"))
            opener = (lambda data=head: io.BytesIO(data)) if streaming else e.open
        c = classify(name, head, opener)
        w.add(node=e.path, path=e.path, name=name, size=e.size, mtime=e.mtime, note=note, **c, **hs)


BODY_RE = re.compile(r"^[^|]*\|(.*)\|([^|]*)\|([^|]*)\|[^|]*\|[^|]*\|(\d+)\|(\d+)\|(\d+)\|(\d+)\|(\d+)\s*$")


def _partition_offsets(mm: str) -> list:
    """Start sectors of partitions that may hold a file system, from mmls output — handles both GPT and MBR
    layouts (the older parser only matched MBR, so GPT disks like EnCase LoneWolf looked empty)."""
    offs, seen = [], set()
    for line in mm.splitlines():
        m = re.match(r"^\s*\d{2,3}:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", line)
        if not m:
            continue
        slot, start, length, desc = m.group(1), int(m.group(2)), int(m.group(4)), m.group(5).strip().lower()
        if slot.lower() == "meta" or set(slot) <= {"-"}:
            continue
        if length <= 1 or any(k in desc for k in ("unallocated", "safety table", "gpt header",
                                                  "partition table", "primary table", "extended")):
            continue
        if start not in seen:
            seen.add(start)
            offs.append(start)
    return offs


def run_image(args, w: Writer):
    """Disk images through The Sleuth Kit: fls -r -m lists every file (allocated and deleted) with its MACB
    times; content signatures are read with icat for files whose type matters (media, documents, archives,
    executables, databases, unknown/no extension, and all deleted files), several at a time."""
    tb = Path(args.tsk_bin)
    exe = lambda n: str(tb / (n + (".exe" if os.name == "nt" else "")))
    img = args.evidence
    mm = subprocess.run([exe("mmls"), img], capture_output=True, creationflags=NOWIN).stdout.decode("utf-8", "replace")
    offs = _partition_offsets(mm)
    if not offs:
        offs = [0]
    elif 0 not in offs:
        offs = offs + [0]          # also try the whole image as one filesystem (unpartitioned volume)
    print(f"[catalog] partition offsets to examine: {', '.join(str(o) for o in offs)}", flush=True)
    todo = []
    seen_nodes: set = set()
    for off in offs:
        print(f"[catalog] volume at sector {off}: listing files ...", flush=True)
        p = subprocess.run([exe("fls"), "-r", "-p", "-m", "/", "-o", str(off), img], capture_output=True, creationflags=NOWIN)
        out = p.stdout.decode("utf-8", "replace")
        if not out.strip():
            err = p.stderr.decode("utf-8", "replace").strip()
            print(f"[catalog]   skipped: {err[:200] or 'no readable file system'}", flush=True)
            continue
        for line in out.splitlines():
            m = BODY_RE.match(line)
            if not m:
                continue
            path, inode, mode = m.group(1), m.group(2), m.group(3)
            if mode[:1] in ("d", "V") or (len(mode) > 2 and mode[2] in ("d", "V")):
                continue
            deleted = False
            for suf in (" (deleted-realloc)", " (deleted)"):
                if path.endswith(suf):
                    path, deleted = path[: -len(suf)], True
            if path.endswith(("/.", "/..")) or "$OrphanFiles" in path and path.rstrip("/").endswith("$OrphanFiles"):
                continue
            ino = inode.split("-")[0] if "-" in inode and inode.count("-") >= 2 else inode
            node = f"v{off}:{inode}"
            if node in seen_nodes:
                continue
            seen_nodes.add(node)
            size, at, mt, ct, cr = (int(m.group(i)) for i in range(4, 9))
            name = path.rstrip("/").rsplit("/", 1)[-1]
            rec = {"node": node, "path": path.lstrip("/"), "name": name, "size": size,
                   "mtime": mt or None, "atime": at or None, "ctime": ct or None, "crtime": cr or None,
                   "deleted": deleted, "volume": f"sector {off}"}
            by = by_ext(name)
            ext = os.path.splitext(name)[1].lower()
            want = args.sniff_all or deleted or ext not in SKIP_SNIFF_EXT
            todo.append((rec, off, inode, want and size > 0))

    def head_of(off, inode, size):
        try:
            pr = subprocess.Popen([exe("icat"), "-o", str(off), img, inode], stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, creationflags=NOWIN)
            if args.hash and size <= args.hash_max_mb * (1 << 20):
                md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
                head = pr.stdout.read(HEAD)
                data = head
                while data:
                    md5.update(data); sha1.update(data); sha256.update(data)
                    data = pr.stdout.read(1 << 20)
                pr.wait()
                return head, {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}
            head = pr.stdout.read(HEAD)
            pr.kill()
            pr.wait()
            return head, {}
        except Exception:  # noqa: BLE001
            return None, {}

    print(f"[catalog] {len(todo):,} files listed; reading signatures of {sum(1 for t in todo if t[3]):,} ...", flush=True)
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {}
        for rec, off, inode, want in todo:
            if want:
                futs[ex.submit(head_of, off, inode, rec["size"])] = rec
            else:
                w.add(**rec, **classify(rec["name"], None))
        for fu in cf.as_completed(futs):
            rec = futs[fu]
            head, hs = fu.result()
            c = classify(rec["name"], head, (lambda h=head: io.BytesIO(h)) if head else None)
            w.add(**rec, **c, **hs)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--ev-id", required=True)
    ap.add_argument("--kind", default="")
    ap.add_argument("--etype", default="")
    ap.add_argument("--hash", action="store_true")
    ap.add_argument("--hash-max-mb", type=int, default=2048)
    ap.add_argument("--sniff-all", action="store_true")
    ap.add_argument("--tsk-bin", default="")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--carved", action="store_true", help="evidence is a (carved) source")
    a = ap.parse_args()
    t0 = time.time()
    w = Writer(a.db, a.ev_id)
    if a.kind == "image":
        if not a.tsk_bin:
            print("[error] The Sleuth Kit is needed to catalog disk images (Tools page).", flush=True)
            sys.exit(2)
        run_image(a, w)
    else:
        run_logical(a, w)
    if a.carved:
        w.flush()
        w.con.execute("UPDATE files SET carved=1 WHERE ev=?", (a.ev_id,))
    w.done(f"hash={a.hash} sniff_all={a.sniff_all}", time.time() - t0)
    print(f"[catalog] done: {w.n:,} files in {time.time() - t0:.0f}s  " +
          "  ".join(f"{k}:{v}" for k, v in sorted(w.cats.items())), flush=True)


if __name__ == "__main__":
    main()
