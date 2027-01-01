"""Shared helpers for module scripts (run as separate processes)."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dfir_aio.core.vfs import Entry, UnsupportedEvidence, iter_entries, materialize  # noqa: E402,F401


def base_parser(desc: str) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=desc)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--kind", default="")
    ap.add_argument("--etype", default="")
    ap.add_argument("--out", required=True)
    return ap


def entries(args):
    try:
        yield from iter_entries(args.evidence, args.kind, args.etype)
    except UnsupportedEvidence as e:
        print(f"[error] {e}", flush=True)
        sys.exit(2)


class Progress:
    def __init__(self, label: str, every: float = 5.0):
        self.label, self.every, self.t0, self.last, self.n = label, every, time.time(), 0.0, 0

    def tick(self, extra: str = "") -> None:
        self.n += 1
        now = time.time()
        if now - self.last >= self.every:
            self.last = now
            print(f"[{self.label}] {self.n} processed  {extra}", flush=True)

    def done(self, extra: str = "") -> None:
        print(f"[{self.label}] finished: {self.n} in {time.time() - self.t0:.1f}s  {extra}", flush=True)


def write_json(path: Path, data) -> None:
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False), "utf-8")


IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".heic", ".heif"}
VIDEO_EXT = {".mp4", ".mov", ".m4v", ".3gp", ".avi", ".mkv", ".webm", ".wmv", ".mpg", ".mpeg"}
AUDIO_EXT = {".mp3", ".m4a", ".aac", ".wav", ".amr", ".opus", ".ogg", ".caf", ".flac", ".wma", ".awb"}


def sniff(head: bytes) -> str:
    """Tiny magic-number identification (enough to spot renamed media/databases)."""
    sigs = [
        (b"\xff\xd8\xff", "jpeg"), (b"\x89PNG\r\n\x1a\n", "png"), (b"GIF8", "gif"), (b"BM", "bmp"),
        (b"SQLite format 3\x00", "sqlite"), (b"bplist00", "bplist"), (b"PK\x03\x04", "zip"),
        (b"%PDF", "pdf"), (b"\x1f\x8b", "gzip"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"MZ", "exe"),
        (b"\x7fELF", "elf"), (b"ElfFile\x00", "evtx"), (b"regf", "registry"), (b"ID3", "mp3"),
        (b"OggS", "ogg"), (b"#!AMR", "amr"), (b"fLaC", "flac"), (b"\x1aE\xdf\xa3", "mkv/webm"),
        (b"<?xml", "xml"), (b"{", "json"), (b"caff", "caf"),
    ]
    for s, name in sigs:
        if head.startswith(s):
            return name
    if len(head) > 12 and head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"mif1", b"msf1", b"heim", b"heis"):
            return "heic"
        if brand.startswith(b"M4A"):
            return "m4a"
        if brand.startswith(b"3g"):
            return "3gp"
        if brand.startswith(b"qt"):
            return "mov"
        return "mp4"
    if head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "wav"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    if head[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff"
    return ""


EXT_FOR = {"jpeg": {".jpg", ".jpeg", ".jfif"}, "png": {".png"}, "gif": {".gif"}, "bmp": {".bmp"},
           "sqlite": {".db", ".sqlite", ".sqlite3", ".sqlitedb", ".storedata", ".db3", ""},
           "pdf": {".pdf"}, "zip": {".zip", ".docx", ".xlsx", ".pptx", ".apk", ".jar", ".ipa", ".odt", ".ufdr", ".kmz"},
           "heic": {".heic", ".heif"}, "mp4": {".mp4", ".m4v", ".mp4v"}, "mov": {".mov", ".qt"},
           "m4a": {".m4a", ".aac"}, "3gp": {".3gp", ".3g2"}, "wav": {".wav"}, "webp": {".webp"},
           "tiff": {".tif", ".tiff", ".dng", ".cr2", ".nef", ".arw"}, "mp3": {".mp3"}, "exe": {".exe", ".dll", ".sys", ".scr", ".com", ".efi", ".mui", ".ocx", ".cpl", ".drv"}}


def media_kind(path: str, head: bytes = b"") -> str:
    ext = os.path.splitext(path)[1].lower()
    t = sniff(head) if head else ""
    if ext in IMAGE_EXT or t in ("jpeg", "png", "gif", "bmp", "webp", "heic", "tiff"):
        return "image"
    if ext in VIDEO_EXT or t in ("mp4", "mov", "3gp", "mkv/webm"):
        return "video"
    if ext in AUDIO_EXT or t in ("mp3", "m4a", "wav", "ogg", "amr", "flac", "caf"):
        return "audio"
    return ""
