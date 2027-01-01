"""Encryption detector: scan a data source for encrypted volumes and files.

Two passes:
  * volume level (disk images) - read the first sectors of every partition (mmcat) and look for BitLocker /
    LUKS signatures, so a whole encrypted volume is reported even when its file system can't be read.
  * file level - over the file catalog, read the head (and, for small files, the tail) of every candidate
    file and classify with core/encryption. Large files are sampled head-only for entropy so multi-GB
    containers are not copied whole.

Writes <out>/encrypted.jsonl for the importer. Everything is a lead for the examiner, never a conclusion.

    python encryption_run.py --case <case root> --ev <id> [--tsk-bin DIR] --out <dir>
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dfir_aio.core import catalog, encryption, fsview  # noqa: E402
from dfir_aio.core.case import Case  # noqa: E402
from dfir_aio.core.config import IS_WINDOWS  # noqa: E402

NOWIN = 0x08000000 if IS_WINDOWS else 0   # CREATE_NO_WINDOW: never pop a console window per spawned tool

HEAD = 1 << 20              # bytes read from the start of every candidate
TAIL = 64 * 1024           # tail read (PDF /Encrypt) for files we copy whole
SMALL = 64 * 1024 * 1024   # files up to this size are read whole (head + tail); larger are head-only
MAX_FILES = 40000          # safety cap on how many files we read
SIG_ONLY = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".heic", ".heif", ".mp4",
            ".mov", ".avi", ".mkv", ".mp3", ".wav", ".m4a", ".txt", ".log", ".html", ".htm", ".xml", ".csv"}


def _head_image(tsk_bin, img, off, ino, n):
    icat = str(Path(tsk_bin) / "icat")
    p = subprocess.Popen([icat, "-o", str(off), str(img), str(ino)], stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, creationflags=NOWIN)
    try:
        return p.stdout.read(n)
    finally:
        try:
            p.stdout.close()
            p.terminate()
        except Exception:  # noqa: BLE001
            pass


def _volume_scan(img, tsk_bin, log):
    """Read the head of every partition and flag encrypted volumes (BitLocker / LUKS)."""
    rows = []
    mmls = str(Path(tsk_bin) / "mmls")
    mmcat = str(Path(tsk_bin) / "mmcat")
    try:
        out = subprocess.run([mmls, str(img)], capture_output=True, text=True, timeout=120,
                             creationflags=NOWIN).stdout
    except Exception as e:  # noqa: BLE001
        log(f"[encryption] mmls failed: {e}")
        return rows
    import re
    for line in out.splitlines():
        m = re.match(r"^\s*(\d{2,3}):\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", line)
        if not m:
            continue
        slot, addr, start, end, length, desc = m.groups()
        if addr.lower() in ("meta", "-----") or int(length) <= 1 or "unallocated" in desc.lower():
            continue
        try:
            p = subprocess.Popen([mmcat, str(img), slot], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 creationflags=NOWIN)
            head = p.stdout.read(1 << 16)
            p.stdout.close(); p.terminate()
        except Exception:  # noqa: BLE001
            continue
        hit = encryption.classify(f"partition {slot}", head, int(length) * 512)
        if hit and "volume" in hit["kind"].lower():
            rows.append({"Finding": hit["kind"], "Detail": hit["detail"], "Confidence": hit["confidence"],
                         "Partition": f"{slot} ({desc.strip()})", "Offset (sector)": int(start),
                         "Path": f"[volume] partition {slot} @ sector {start}", "Source": "partition table"})
            log(f"[encryption] volume: partition {slot} -> {hit['kind']}")
    return rows


def _candidate(r):
    ext = ("." + (r["name"] or "").rsplit(".", 1)[-1].lower()) if "." in (r["name"] or "") else ""
    if ext in SIG_ONLY:
        return False
    if (r["category"] or "") == "Encrypted":
        return True
    if ext in encryption.WANT_EXT:
        return True
    if (r["size"] or 0) >= (1 << 20) and (r["category"] or "") in ("Other", "Archives", "Encrypted", "Databases", ""):
        return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", required=True)
    ap.add_argument("--ev", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--tsk-bin", default="")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    case = Case(Path(a.case))
    ev = case.evidence(a.ev)
    con = catalog.connect(case)
    if not con:
        print("[encryption] no file catalog; run the file listing first", flush=True)
        return 0

    def log(m):
        print(m, flush=True)

    rows = []
    # volume-level (disk images)
    if ev and ev.get("kind") == "image" and a.tsk_bin:
        rows += _volume_scan(ev["path"], a.tsk_bin, log)

    # file-level
    files = [dict(r) for r in con.execute(
        "SELECT ev, node, path, name, size, category, deleted, carved FROM files WHERE ev=? AND deleted=0 "
        "ORDER BY size DESC", (a.ev,)).fetchall()]
    con.close()
    import time
    is_image = bool(ev and ev.get("kind") == "image" and a.tsk_bin)
    budget = 900 if is_image else 1800          # wall-clock cap so a huge image can never run away
    cap = 6000 if is_image else MAX_FILES       # per-file icat is costly on an image: scan the largest candidates
    t0 = time.time()
    seen = 0
    for r in files:
        if seen >= cap or time.time() - t0 > budget:
            log(f"[encryption] reached scan limit ({seen} files / {int(time.time() - t0)}s); stopping file scan")
            break
        if not _candidate(r):
            continue
        size = r["size"] or 0
        try:
            if is_image:
                off, _, ino = r["node"][1:].partition(":")
                head = _head_image(a.tsk_bin, ev["path"], off, ino, HEAD)
                tail = b""
            else:
                lp = fsview.materialize(case, ev, r["node"])
                with open(lp, "rb") as f:
                    head = f.read(HEAD)
                    tail = b""
                    if 0 < size <= SMALL and size > HEAD:
                        f.seek(max(0, size - TAIL))
                        tail = f.read(TAIL)
        except Exception as e:  # noqa: BLE001
            continue
        seen += 1
        hit = encryption.classify(r["name"] or "", head, size, tail=tail, sample=head)
        if hit:
            rows.append({"Finding": hit["kind"], "Detail": hit["detail"], "Confidence": hit["confidence"],
                         "Partition": "", "Offset (sector)": "", "Path": r["path"],
                         "Size": size, "Deleted": "yes" if r["deleted"] else "",
                         "Carved": "yes" if r["carved"] else "", "Source": "file"})
    log(f"[encryption] scanned {seen} candidate file(s); {len(rows)} finding(s)")
    with open(out / "encrypted.jsonl", "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
