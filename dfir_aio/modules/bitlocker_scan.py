"""Search evidence for BitLocker recovery material - the same targets as BitLocker Key Finder
(North Loop Consulting) - but directly inside any evidence, including E01/raw disk images via The Sleuth Kit:

  * files named like "BitLocker Recovery Key <GUID>.txt" and *.BEK startup-key files
  * 48-digit recovery passwords (8 groups of 6 digits) in TXT / CSV / LOG / RTF / DOCX / XLSX / HTML / XML files
    (under --max-kb), validated with BitLocker's own rule: every group is divisible by 11 and < 720896
  * recovery key IDs (GUIDs) next to them

Output: keys.jsonl (one row per finding), summary.json, keys.txt (unique valid passwords, one per line,
ready for tools that take a BitLocker recovery password), and copies of matching files in hits/.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import entries  # noqa: E402

KEY_RE = re.compile(r"(?<!\d)(\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6})(?!\d)")
ID_RE = re.compile(r"\b([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\b")
NAME_PATTERNS = ["*bitlocker recovery key*", "*.bek", "*bitlocker*key*", "*recovery*key*.txt"]
CONTENT_EXT = {".txt", ".csv", ".log", ".rtf", ".docx", ".xlsx", ".html", ".htm", ".xml", ".json", ".md", ".ini"}
NOWIN = 0x08000000 if os.name == "nt" else 0


def valid_key(k: str) -> bool:
    try:
        return all(int(g) % 11 == 0 and int(g) // 11 < 65536 for g in k.split("-"))
    except ValueError:
        return False


def text_of(name: str, data: bytes) -> str:
    ext = os.path.splitext(name.lower())[1]
    if ext in (".docx", ".xlsx"):
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
            parts = [n for n in z.namelist() if n.startswith(("word/", "xl/sharedStrings", "xl/worksheets/")) and n.endswith(".xml")]
            raw = " ".join(z.read(n).decode("utf-8", "replace") for n in parts)
            return re.sub(r"<[^>]+>", " ", raw)
        except Exception:
            return ""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or data[1:2] == b"\x00":
        try:
            return data.decode("utf-16", "replace")
        except Exception:
            pass
    t = data.decode("utf-8", "replace")
    if ext == ".rtf":
        t = re.sub(r"\\[a-z]+-?\d* ?|[{}]", " ", t)
    return t


def scan_bytes(name: str, data: bytes):
    t = text_of(name, data)
    out = []
    for m in KEY_RE.finditer(t):
        k = m.group(1)
        near = t[max(0, m.start() - 400): m.end() + 400]
        ids = ID_RE.findall(near)
        out.append({"recovery_password": k, "valid_checksum": valid_key(k), "key_id": ids[0] if ids else "",
                    "context": re.sub(r"\s+", " ", near)[:300]})
    return out


def bek_info(data: bytes) -> dict:
    """A .BEK is a BitLocker external key file (FVE metadata); its 16-byte key GUID sits at offset 0x30."""
    info = {"bek_size": len(data)}
    if len(data) >= 0x40:
        g = data[0x30:0x40]
        try:
            import uuid
            info["bek_key_guid"] = str(uuid.UUID(bytes_le=g)).upper()
        except Exception:
            pass
    return info


class Out:
    def __init__(self, out: Path):
        self.out = out
        (out / "hits").mkdir(parents=True, exist_ok=True)
        self.f = open(out / "keys.jsonl", "w", encoding="utf-8")
        self.n = 0
        self.keys = {}
        self.files = 0

    def keep(self, name, data):
        h = hashlib.sha1(name.encode("utf-8", "replace")).hexdigest()[:8]
        dest = self.out / "hits" / f"{h}_{os.path.basename(name)[:80]}"
        dest.write_bytes(data)
        return str(dest)

    def add(self, rec):
        self.f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        self.n += 1
        if rec.get("recovery_password") and rec.get("valid_checksum"):
            self.keys.setdefault(rec["recovery_password"], rec.get("key_id", ""))


def handle(o: Out, path: str, data_fn, size: int, max_kb: int, volume=""):
    low = os.path.basename(path).lower()
    ext = os.path.splitext(low)[1]
    name_hit = any(fnmatch.fnmatch(low, p) for p in NAME_PATTERNS)
    if not name_hit and (ext not in CONTENT_EXT or size > max_kb * 1024):
        return
    try:
        data = data_fn()
    except Exception as e:
        print(f"[warn] {path}: {e}", flush=True)
        return
    o.files += 1
    finds = [] if ext == ".bek" else scan_bytes(path, data)
    if name_hit or finds:
        kept = o.keep(path, data)
        if ext == ".bek":
            o.add({"type": "BEK startup key file", "file": path, "volume": volume, "copy": kept, **bek_info(data)})
            print(f"[BEK] {path}", flush=True)
        elif not finds:
            o.add({"type": "Key-like file name (no password inside)", "file": path, "volume": volume, "copy": kept})
        for f in finds:
            o.add({"type": "Recovery password", "file": path, "volume": volume, "copy": kept, **f})
            print(f"[KEY] {f['recovery_password']} {'valid' if f['valid_checksum'] else 'checksum FAILS'} in {path}",
                  flush=True)


def scan_image(o: Out, img: str, tsk_bin: Path, max_kb: int):
    exe = lambda n: str(tsk_bin / (n + (".exe" if os.name == "nt" else "")))
    mm = subprocess.run([exe("mmls"), img], capture_output=True, creationflags=NOWIN).stdout.decode("utf-8", "replace")
    offs = [int(m.group(1)) for m in re.finditer(r"^\s*\d+:\s+\d+:\d+\s+(\d+)\s+\d+\s+\d+", mm, re.M)] or [0]
    for off in offs:
        print(f"Volume at sector {off}: listing files ...", flush=True)
        p = subprocess.run([exe("fls"), "-r", "-p", "-o", str(off), img], capture_output=True, creationflags=NOWIN)
        listing = p.stdout.decode("utf-8", "replace")
        if not listing.strip():
            err = p.stderr.decode("utf-8", "replace").strip()
            note = "BitLocker-encrypted or unsupported file system" if "encrypt" in err.lower() or "bitlocker" in err.lower() \
                else (err[:200] or "no file system")
            o.add({"type": "Volume not readable", "volume": f"sector {off}", "note": note})
            print(f"  [skip] {note}", flush=True)
            continue
        n = 0
        for line in listing.splitlines():
            m = re.match(r"^(\S)/(\S)\s+(\*\s+)?([\d\-]+)(?:\(realloc\))?:\t(.*)$", line)
            if not m or m.group(2) == "d":
                continue
            inode, path = m.group(4), m.group(5)
            low = os.path.basename(path).lower()
            ext = os.path.splitext(low)[1]
            if not (any(fnmatch.fnmatch(low, pp) for pp in NAME_PATTERNS) or ext in CONTENT_EXT):
                continue
            n += 1

            def data_fn(inode=inode):
                r = subprocess.run([exe("icat"), "-o", str(off), img, inode], capture_output=True, creationflags=NOWIN)
                return r.stdout[: max(max_kb * 1024, 1 << 20)]
            handle(o, ("[deleted] " if m.group(3) else "") + path, data_fn, 0, max_kb, volume=f"sector {off}")
        print(f"  {n} candidate files checked", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--kind", default="")
    ap.add_argument("--etype", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--tsk-bin", default="")
    ap.add_argument("--max-kb", type=int, default=1024)
    args = ap.parse_args()
    o = Out(Path(args.out))
    if args.kind == "image":
        if not args.tsk_bin:
            print("[error] The Sleuth Kit is needed to search inside disk images (Tools page).")
            sys.exit(2)
        scan_image(o, args.evidence, Path(args.tsk_bin), args.max_kb)
    else:
        for e in entries(args):
            handle(o, e.path, lambda e=e: e.open().read(), e.size, args.max_kb)
    o.f.close()
    (Path(args.out) / "keys.txt").write_text("".join(f"{k}\n" for k in o.keys), "utf-8")
    summary = {"files_checked": o.files, "findings": o.n, "valid_recovery_passwords": len(o.keys),
               "keys": [{"recovery_password": k, "key_id": v} for k, v in o.keys.items()]}
    (Path(args.out) / "summary.json").write_text(json.dumps(summary, indent=2), "utf-8")
    print(f"Done: {o.files} files checked, {o.n} findings, {len(o.keys)} valid recovery password(s).", flush=True)


if __name__ == "__main__":
    main()
