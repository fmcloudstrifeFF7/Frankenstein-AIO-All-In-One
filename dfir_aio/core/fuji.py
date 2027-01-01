"""Fuji (Forensic Unattended Juicy Imaging, github.com/Lazza/Fuji) macOS acquisitions.

Fuji writes, in a folder named after the acquisition (default "Mac_Acquisition"):
  * <name>.dmg  (UDZO-compressed APFS/HFS+ image of the live macOS file system)  — or <name>.zip,
  * <name>.txt  (the acquisition report), starting with "Fuji - Forensic Unattended Juicy Imaging".

The report holds the case, examiner, notes, start/end time, source, acquisition method, the Mac's hardware
and volume information, and the image's MD5/SHA-1/SHA-256. This module finds and parses that report; it is used
to tag a data source as a Fuji acquisition and to feed the Identified Device card.
"""
from __future__ import annotations

import re
from pathlib import Path

REPORT_HEAD = "Fuji - Forensic Unattended Juicy Imaging"
IMAGE_SUFFIXES = (".dmg", ".zip", ".sparseimage")


def is_report(p: Path) -> bool:
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return REPORT_HEAD in f.read(200)
    except OSError:
        return False


def find_report(path: Path) -> Path | None:
    """The Fuji .txt report for a folder, a .dmg/.zip, or the report file itself."""
    p = Path(path)
    if p.is_file():
        if p.suffix.lower() == ".txt" and is_report(p):
            return p
        if p.suffix.lower() in IMAGE_SUFFIXES:
            sib = p.with_suffix(".txt")
            if sib.is_file() and is_report(sib):
                return sib
            for t in p.parent.glob("*.txt"):
                if is_report(t):
                    return t
        return None
    if p.is_dir():
        for t in sorted(p.glob("*.txt")) + sorted(p.glob("*/*.txt")):
            if is_report(t):
                return t
    return None


def find_image(report: Path) -> Path | None:
    """The acquired image that a Fuji report describes (same base name, or the only one beside it)."""
    base = report.with_suffix("")
    for s in IMAGE_SUFFIXES:
        if base.with_suffix(s).is_file():
            return base.with_suffix(s)
    imgs = [q for s in IMAGE_SUFFIXES for q in report.parent.glob(f"*{s}")]
    return imgs[0] if len(imgs) == 1 else None


def parse(report: Path) -> dict:
    """Pull the fields out of a Fuji report into a flat dict (plus the raw hardware/volume blocks)."""
    try:
        text = Path(report).read_text("utf-8", "replace")
    except OSError:
        return {}
    d: dict = {"report_path": str(report)}
    for key, field in (("Case name", "case"), ("Examiner", "examiner"), ("Notes", "notes"),
                       ("Start time", "start"), ("End time", "end"), ("Source", "source"),
                       ("Acquisition method", "method"), ("Version", "fuji_version")):
        m = re.search(rf"^{re.escape(key)}:\s*(.*)$", text, re.M)
        if m and m.group(1).strip():
            d[field] = m.group(1).strip()
    for algo in ("MD5", "SHA1", "SHA256"):
        m = re.search(rf"{algo}:\s*([0-9a-fA-F]{{16,}})", text)
        if m:
            d[algo.lower()] = m.group(1).lower()
    # hardware block: Fuji prints `system_profiler`-style "Key: Value" lines between separators
    hw = {}
    for m in re.finditer(r"^\s{0,10}([A-Z][\w /()\-\.]{2,40}):\s*(.+?)\s*$", text, re.M):
        k, v = m.group(1).strip(), m.group(2).strip()
        if k in ("Case name", "Examiner", "Notes", "Start time", "End time", "Source",
                 "Acquisition method", "Running in recovery environment", "MD5", "SHA1", "SHA256", "Volume"):
            continue
        if v and k not in hw:
            hw[k] = v
    d["hardware"] = hw
    return d


# Fuji report fields mapped to Identified Device labels (hardware keys are system_profiler's own names)
HW_MAP = [
    ("Make / manufacturer", r"^(manufacturer)$", "Apple"),
    ("Model", r"model name|model identifier"),
    ("Model number", r"model number"),
    ("Serial number", r"serial number"),
    ("Hardware UUID", r"hardware uuid"),
    ("Provisioning UDID", r"provisioning udid"),
    ("Chip / processor", r"^chip$|processor name|processor"),
    ("macOS version", r"system version|macos|os version"),
    ("Computer name", r"^computer name$|^local host name$"),
    ("Activation Lock", r"activation lock"),
]
