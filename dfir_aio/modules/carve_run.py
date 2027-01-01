"""Carve JPEG, PNG, GIF, PDF and ZIP/Office files from the unallocated space of a disk image.

Scope:
  free  - free (unallocated) blocks inside each file system, read with The Sleuth Kit's blkls
  all   - the above plus disk areas outside any partition (mmls 'Unallocated' slots, read with img_cat)

Files are recovered by structure, not just header-to-footer: JPEG segments are walked to the end of the
main image (so an embedded EXIF thumbnail doesn't cut it short), PNG chunks to IEND, GIF blocks to the
trailer, ZIP to its end-of-central-directory record, PDF to its last %%EOF. Pictures are test-decoded and
broken ones dropped. Output: <out>/<volume>_<offset>.<ext> plus carved.jsonl.

    python carve_run.py --evidence IMG --out DIR --tsk-bin DIR [--scope all|free] [--types jpg,png,gif,pdf,zip]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import zipfile
import io
from pathlib import Path

NOWIN = 0x08000000 if os.name == "nt" else 0
CHUNK = 32 << 20
MAX = {"jpg": 40 << 20, "png": 40 << 20, "gif": 20 << 20, "pdf": 80 << 20, "zip": 120 << 20}
LOOK = max(MAX.values())
HEADERS = {
    "jpg": [b"\xff\xd8\xff\xe0", b"\xff\xd8\xff\xe1", b"\xff\xd8\xff\xdb", b"\xff\xd8\xff\xee", b"\xff\xd8\xff\xe2"],
    "png": [b"\x89PNG\r\n\x1a\n"],
    "gif": [b"GIF87a", b"GIF89a"],
    "pdf": [b"%PDF-1.", b"%PDF-2."],
    "zip": [b"PK\x03\x04\x14\x00", b"PK\x03\x04\x0a\x00", b"PK\x03\x04\x2d\x00"],
}


class Need(Exception):
    """More data is needed to finish this file."""


# ------------------------------------------------------------------------------- structure walkers
def end_jpg(b, s, lim):
    i = s + 2
    while True:
        if i + 4 > lim:
            raise Need
        if b[i] != 0xFF:
            return None
        m = b[i + 1]
        if m == 0xFF:
            i += 1
            continue
        if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7:
            i += 2
            continue
        if m == 0xD9:
            return i + 2
        ln = struct.unpack(">H", b[i + 2:i + 4])[0]
        if ln < 2:
            return None
        i += 2 + ln
        if m == 0xDA:                               # start of scan: entropy-coded data follows
            while True:
                j = b.find(b"\xff", i, lim)
                if j < 0 or j + 1 >= lim:
                    raise Need
                n = b[j + 1]
                if n == 0x00 or 0xD0 <= n <= 0xD7 or n == 0xFF:
                    i = j + (1 if n == 0xFF else 2)
                    continue
                if n == 0xD9:
                    return j + 2
                i = j                               # another marker (progressive JPEG: next scan / DHT)
                break


def end_png(b, s, lim):
    i = s + 8
    while True:
        if i + 12 > lim:
            raise Need
        ln = struct.unpack(">I", b[i:i + 4])[0]
        typ = bytes(b[i + 4:i + 8])
        if not re.fullmatch(rb"[A-Za-z]{4}", typ) or ln > (40 << 20):
            return None
        i += 12 + ln
        if typ == b"IEND":
            return i


def _subblocks(b, i, lim):
    while True:
        if i >= lim:
            raise Need
        n = b[i]
        i += 1
        if n == 0:
            return i
        i += n


def end_gif(b, s, lim):
    if s + 13 > lim:
        raise Need
    flags = b[s + 10]
    i = s + 13 + (3 * (2 ** ((flags & 7) + 1)) if flags & 0x80 else 0)
    while True:
        if i >= lim:
            raise Need
        t = b[i]
        if t == 0x3B:
            return i + 1
        if t == 0x21:
            i = _subblocks(b, i + 2, lim)
        elif t == 0x2C:
            if i + 10 > lim:
                raise Need
            f = b[i + 9]
            i += 10 + (3 * (2 ** ((f & 7) + 1)) if f & 0x80 else 0)
            i = _subblocks(b, i + 1, lim)
        else:
            return None


def end_zip(b, s, lim):
    j = b.find(b"PK\x05\x06", s + 30, lim)
    if j < 0:
        if lim - s < MAX["zip"]:
            raise Need
        return None
    if j + 22 > lim:
        raise Need
    clen = struct.unpack("<H", b[j + 20:j + 22])[0]
    return j + 22 + clen


def end_pdf(b, s, lim):
    j = b.find(b"%%EOF", s + 8, lim)
    if j < 0:
        if lim - s < MAX["pdf"]:
            raise Need
        return None
    end = j + 5
    nxt_pdf = b.find(b"%PDF-", s + 8, lim)
    while True:                                     # incremental updates append more %%EOF markers
        k = b.find(b"%%EOF", end, min(lim, end + (1 << 20)))
        if k < 0 or (0 <= nxt_pdf < k):
            break
        end = k + 5
    while end < lim and b[end] in (0x0d, 0x0a):
        end += 1
    return end


ENDS = {"jpg": end_jpg, "png": end_png, "gif": end_gif, "zip": end_zip, "pdf": end_pdf}


def valid(kind, data: bytes) -> tuple[bool, str]:
    """Drop junk; return (ok, refined extension)."""
    if len(data) < {"jpg": 1024, "png": 100, "gif": 40, "pdf": 200, "zip": 100}[kind]:
        return False, kind
    if kind in ("jpg", "png", "gif"):
        try:
            from PIL import Image
            with Image.open(io.BytesIO(data)) as im:
                w, h = im.size
                im.verify()
            return (w >= 16 and h >= 16), kind
        except Exception:  # noqa: BLE001
            return (kind == "jpg" and data.endswith(b"\xff\xd9") and b"\xff\xda" in data[:200000]), kind
    if kind == "zip":
        try:
            names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        except Exception:  # noqa: BLE001
            return False, kind
        j = " ".join(names[:300])
        return True, ("docx" if "word/" in j else "xlsx" if "xl/" in j else "pptx" if "ppt/" in j else
                      "apk" if "AndroidManifest.xml" in j else "zip")
    if kind == "pdf":
        return (b" obj" in data[:1 << 20] or b"\nobj" in data[:1 << 20]), kind
    return True, kind


# ------------------------------------------------------------------------------- stream scanner
def scan(stream, label, out: Path, types, log, stats):
    sigs = [(k, h) for k in types for h in HEADERS[k]]
    buf = bytearray()
    base = 0
    eof = False
    pos = 0                                         # next search position (relative to buf)
    while True:
        if not eof and len(buf) - pos < LOOK + CHUNK:
            data = stream.read(CHUNK)
            if not data:
                eof = True
            else:
                buf += data
        lim = len(buf)
        stop = lim if eof else max(pos, lim - LOOK)
        # nearest header in [pos, stop)
        best = None
        for k, h in sigs:
            j = buf.find(h, pos, stop)
            if j >= 0 and (best is None or j < best[0]):
                best = (j, k)
        if best is None:
            if eof:
                break
            pos = stop
            # drop consumed bytes
            if pos > CHUNK:
                del buf[:pos]
                base += pos
                pos = 0
            continue
        j, k = best
        try:
            end = ENDS[k](buf, j, min(lim, j + MAX[k]))
        except Need:
            if not eof and lim - j < MAX[k]:
                data = stream.read(CHUNK)          # read more, then try this header again
                if not data:
                    eof = True
                else:
                    buf += data
                continue
            end = None
        except (IndexError, struct.error):
            end = None
        if end and end - j <= MAX[k]:
            data = bytes(buf[j:end])
            ok, ext = valid(k, data)
            if ok:
                off = base + j
                name = f"{label}_{off:012d}.{ext}"
                (out / name).write_bytes(data)
                rec = {"file": name, "type": ext.upper(), "size": len(data), "offset": off, "source": label,
                       "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
                       "sha256": hashlib.sha256(data).hexdigest()}
                log.write(json.dumps(rec) + "\n")
                stats[ext] = stats.get(ext, 0) + 1
                print(f"[carve] {ext.upper():5} {len(data):>10,} bytes at {label}+{off:,}", flush=True)
                pos = end
                continue
        pos = j + 1
    return base + len(buf)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--tsk-bin", required=True)
    ap.add_argument("--scope", choices=["all", "free"], default="all")
    ap.add_argument("--types", default="jpg,png,gif,pdf,zip")
    ap.add_argument("--meta", default="", help="folder for carved.jsonl / summary.json (default: --out)")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    types = [t.strip() for t in a.types.split(",") if t.strip() in HEADERS]
    tb = Path(a.tsk_bin)
    exe = lambda n: str(tb / (n + (".exe" if os.name == "nt" else "")))
    mm = subprocess.run([exe("mmls"), a.evidence], capture_output=True, creationflags=NOWIN).stdout.decode("utf-8", "replace")
    vols, gaps = [], []
    for m in re.finditer(r"^\s*\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", mm, re.M):
        slot, start, end, length, desc = m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)), m.group(5).strip()
        dl = desc.lower()
        if dl.startswith("unallocated") and end - start > 8:
            gaps.append((start, end))
        elif slot.lower() == "meta" or set(slot) <= {"-"}:
            continue
        elif length > 1 and not dl.startswith(("safety table", "gpt header", "partition table", "primary table", "extended")):
            vols.append(start)      # a real partition (MBR slot "00:00" or GPT slot "000")
    if not vols:
        vols = [0]
    stats: dict = {}
    total = 0
    meta = Path(a.meta) if a.meta else out
    meta.mkdir(parents=True, exist_ok=True)
    with open(meta / "carved.jsonl", "a", encoding="utf-8") as log:
        for off in vols:
            print(f"[carve] volume at sector {off}: reading free space (blkls) ...", flush=True)
            p = subprocess.Popen([exe("blkls"), "-o", str(off), a.evidence], stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, creationflags=NOWIN)
            n = scan(p.stdout, f"vol{off}_free", out, types, log, stats)
            err = p.stderr.read().decode("utf-8", "replace").strip()
            p.wait()
            if n == 0 and err:
                print(f"[carve]   not readable as a file system ({err[:160]}); reading the whole volume raw", flush=True)
                if a.scope == "all":
                    p = subprocess.Popen([exe("img_cat"), "-s", str(off), a.evidence], stdout=subprocess.PIPE,
                                         stderr=subprocess.DEVNULL, creationflags=NOWIN)
                    n = scan(p.stdout, f"vol{off}_raw", out, types, log, stats)
                    p.wait()
            total += n
        if a.scope == "all":
            for s, e in gaps:
                print(f"[carve] unpartitioned space, sectors {s}-{e} ...", flush=True)
                p = subprocess.Popen([exe("img_cat"), "-s", str(s), "-e", str(e), a.evidence], stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, creationflags=NOWIN)
                total += scan(p.stdout, f"gap{s}", out, types, log, stats)
                p.wait()
    summary = {"scanned_bytes": total, "carved": stats, "scope": a.scope, "types": types}
    (meta / "summary.json").write_text(json.dumps(summary, indent=2), "utf-8")
    print(f"[carve] done: scanned {total / 1e6:,.0f} MB; carved " +
          (", ".join(f"{v} {k.upper()}" for k, v in stats.items()) or "nothing"), flush=True)


if __name__ == "__main__":
    main()
