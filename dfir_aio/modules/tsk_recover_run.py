"""Recover deleted (unallocated) files from a disk image, one file system at a time.

tsk_recover opens a single file system, so on a whole-disk image (MBR/GPT) it must be
given the sector offset of each partition (-o). This runner enumerates partitions with
mmls, skips the non-file-system slots (unallocated, extended, meta, Microsoft reserved),
and runs tsk_recover on each real volume into recovered/vol_<offset>/. For a bare
single-file-system image (no partition table) it runs tsk_recover directly.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

NOWIN = 0x08000000 if os.name == "nt" else 0
# mmls slot label is a digit only for real partitions (Meta / ------- for the rest)
_SKIP = re.compile(r"unalloc|extend|reserved|safety|gpt|partition table", re.I)


def tool(bindir: Path, name: str) -> str:
    exe = bindir / (name + (".exe" if os.name == "nt" else ""))
    return str(exe) if exe.exists() else name


def partitions(mmls_out: str):
    """Return [(start_sector, description)] for file-system partitions only."""
    parts = []
    for line in mmls_out.splitlines():
        m = re.match(r"\s*\d+:\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.*\S)", line)
        if not m:
            continue
        slot, start, _end, _len, desc = m.groups()
        if not slot.isdigit():          # Meta / -------  -> not a partition
            continue
        if _SKIP.search(desc):          # unallocated / extended / MS reserved
            continue
        parts.append((int(start), desc.strip()))
    return parts


def recover(rec_exe: str, image: str, out: Path, offset, all_files: bool) -> tuple[int, int]:
    out.mkdir(parents=True, exist_ok=True)
    argv = [rec_exe]
    if all_files:
        argv.append("-e")
    if offset is not None:
        argv += ["-o", str(offset)]
    argv += [image, str(out)]
    print("$ " + " ".join(argv), flush=True)
    p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=NOWIN)
    txt = p.stdout.decode("utf-8", "replace").strip()
    if txt:
        print(txt[-2000:], flush=True)
    n = sum(1 for f in out.rglob("*") if f.is_file())
    tag = f" -o {offset}" if offset is not None else ""
    print(f"[tsk_recover{tag}] exit {p.returncode}, {n} file(s)", flush=True)
    return p.returncode, n


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, help="Sleuth Kit bin directory")
    ap.add_argument("--image", required=True)
    ap.add_argument("--out", required=True, help="recovered/ output directory")
    ap.add_argument("--all", action="store_true", help="recover all files, not only deleted")
    a = ap.parse_args()

    bindir = Path(a.bin)
    rec_exe = tool(bindir, "tsk_recover")
    mmls_exe = tool(bindir, "mmls")
    out = Path(a.out)

    print(f"$ {mmls_exe} {a.image}", flush=True)
    mp = subprocess.run([mmls_exe, a.image], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        creationflags=NOWIN)
    parts = partitions(mp.stdout.decode("utf-8", "replace")) if mp.returncode == 0 else []

    total = 0
    if parts:
        print("Found %d file-system partition(s): %s" % (
            len(parts), ", ".join("sector %d (%s)" % (s, d) for s, d in parts)), flush=True)
        ok = 0
        for start, _desc in parts:
            rc, n = recover(rec_exe, a.image, out / f"vol_{start}", start, a.all)
            total += n
            if rc == 0:
                ok += 1
        what = "all" if a.all else "deleted"
        print(f"Total recovered: {total} {what} file(s) across {ok}/{len(parts)} volume(s).", flush=True)
        return 0 if ok else 1

    # No partition table (bare file-system image) -> run directly.
    print("mmls found no file-system partitions; treating image as a single file system.", flush=True)
    rc, n = recover(rec_exe, a.image, out / "vol_0", None, a.all)
    print(f"Total recovered: {n} file(s).", flush=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
