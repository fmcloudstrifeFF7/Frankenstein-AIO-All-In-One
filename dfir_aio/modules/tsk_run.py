"""The Sleuth Kit on a disk image: image/volume info, full file listing (allocated + deleted)
across every volume and APFS pool, and a mactime-style MACB timeline.

Runs the TSK command-line tools (img_stat, mmls, tsk_imageinfo, tsk_gettimes) and converts the
bodyfile into CSV tables: files.csv, deleted.csv, timeline.csv. Timestamps are UTC.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

NOWIN = 0x08000000 if os.name == "nt" else 0


def tool(bindir: Path, name: str) -> str:
    exe = bindir / (name + (".exe" if os.name == "nt" else ""))
    return str(exe) if exe.exists() else name


def run_to_file(argv, dest: Path, label: str) -> int:
    print(f"$ {' '.join(argv)}", flush=True)
    with open(dest, "wb") as f:
        p = subprocess.run(argv, stdout=f, stderr=subprocess.PIPE, creationflags=NOWIN)
    err = p.stderr.decode("utf-8", "replace").strip()
    if err:
        print(err[-3000:], flush=True)
    print(f"[{label}] exit {p.returncode}", flush=True)
    return p.returncode


def iso(t: int) -> str:
    if not t:
        return ""
    try:
        return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return ""


def parse_body_line(line: str):
    """MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime (name may itself contain '|')."""
    parts = line.rstrip("\r\n").split("|")
    if len(parts) < 11:
        return None
    md5, tail, name = parts[0], parts[-9:], "|".join(parts[1:-9])
    inode, mode, uid, gid, size, at, mt, ct, crt = tail
    deleted = "(deleted" in name
    realloc = "(deleted-realloc)" in name
    clean = name.replace(" (deleted-realloc)", "").replace(" (deleted)", "")
    fn_attr = clean.endswith(" ($FILE_NAME)")
    clean = clean.replace(" ($FILE_NAME)", "")
    vol = ""
    if clean.startswith("vol") and "/" in clean:
        vol, _, rest = clean.partition("/")
        if rest.startswith("poolVol"):
            pv, _, rest = rest.partition("/")
            vol = f"{vol}/{pv}"
        clean = "/" + rest
    try:
        ts = [int(x or 0) for x in (at, mt, ct, crt)]
        size_i = int(size or 0)
    except ValueError:
        return None
    return {"volume": vol, "path": clean, "deleted": deleted, "realloc": realloc, "fn_attr": fn_attr,
            "type": mode.split("/")[0] if "/" in mode else "", "mode": mode, "inode": inode, "size": size_i,
            "md5": md5 if md5 != "0" else "", "atime": ts[0], "mtime": ts[1], "ctime": ts[2], "crtime": ts[3]}


def build_tables(body: Path, out: Path) -> dict:
    stats = {"entries": 0, "files": 0, "dirs": 0, "deleted": 0, "volumes": {}, "events": 0}
    tmpdb = out / "timeline_tmp.sqlite"
    if tmpdb.exists():
        tmpdb.unlink()
    db = sqlite3.connect(tmpdb)
    db.execute("CREATE TABLE ev(t INTEGER, macb TEXT, size INTEGER, type TEXT, deleted INTEGER, vol TEXT, path TEXT, inode TEXT, src TEXT)")
    cols = ["volume", "path", "deleted", "type", "size", "modified_utc", "accessed_utc", "changed_utc",
            "created_utc", "inode", "mode", "md5", "source"]
    with open(body, encoding="utf-8", errors="replace") as fb, \
            open(out / "files.csv", "w", encoding="utf-8-sig", newline="") as ff, \
            open(out / "deleted.csv", "w", encoding="utf-8-sig", newline="") as fd:
        wf, wd = csv.writer(ff), csv.writer(fd)
        wf.writerow(cols)
        wd.writerow(cols)
        batch = []
        for line in fb:
            r = parse_body_line(line)
            if not r:
                continue
            stats["entries"] += 1
            src = "$FILE_NAME" if r["fn_attr"] else "$STANDARD_INFORMATION/inode"
            if not r["fn_attr"]:
                if r["type"] == "d":
                    stats["dirs"] += 1
                else:
                    stats["files"] += 1
                if r["deleted"]:
                    stats["deleted"] += 1
                stats["volumes"][r["volume"] or "(single volume)"] = stats["volumes"].get(r["volume"] or "(single volume)", 0) + 1
            row = [r["volume"], r["path"], ("deleted-realloc" if r["realloc"] else "deleted") if r["deleted"] else "",
                   r["type"], r["size"], iso(r["mtime"]), iso(r["atime"]), iso(r["ctime"]), iso(r["crtime"]),
                   r["inode"], r["mode"], r["md5"], src]
            wf.writerow(row)
            if r["deleted"]:
                wd.writerow(row)
            # MACB events: one row per distinct timestamp, like mactime
            times = {}
            for flag, key in (("m", "mtime"), ("a", "atime"), ("c", "ctime"), ("b", "crtime")):
                if r[key]:
                    times.setdefault(r[key], set()).add(flag)
            for t, flags in times.items():
                macb = "".join(f if f in flags else "." for f in "macb")
                batch.append((t, macb, r["size"], r["type"], int(r["deleted"]), r["volume"], r["path"], r["inode"], src))
            if len(batch) >= 50000:
                db.executemany("INSERT INTO ev VALUES(?,?,?,?,?,?,?,?,?)", batch)
                batch.clear()
        if batch:
            db.executemany("INSERT INTO ev VALUES(?,?,?,?,?,?,?,?,?)", batch)
    db.commit()
    print("Sorting timeline ...", flush=True)
    with open(out / "timeline.csv", "w", encoding="utf-8-sig", newline="") as ft:
        w = csv.writer(ft)
        w.writerow(["time_utc", "macb", "volume", "path", "deleted", "type", "size", "inode", "source"])
        for t, macb, size, typ, deleted, vol, path, inode, src in db.execute("SELECT * FROM ev ORDER BY t"):
            w.writerow([iso(t), macb, vol, path, "deleted" if deleted else "", typ, size, inode, src])
            stats["events"] += 1
    db.close()
    tmpdb.unlink()
    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--password", default="")
    ap.add_argument("--md5", action="store_true")
    ap.add_argument("--keys-file", default="", help="BitLocker recovery passwords to try, one per line")
    ap.add_argument("--body-only", default="", help=argparse.SUPPRESS)   # testing: parse an existing bodyfile
    args = ap.parse_args()
    out, bindir, img = Path(args.out), Path(args.bin), args.evidence

    if args.body_only:
        body = Path(args.body_only)
    else:
        run_to_file([tool(bindir, "img_stat"), img], out / "img_stat.txt", "img_stat")
        run_to_file([tool(bindir, "mmls"), img], out / "mmls.txt", "mmls")
        run_to_file([tool(bindir, "tsk_imageinfo"), img], out / "imageinfo.txt", "tsk_imageinfo")
        body = out / "bodyfile.txt"
        argv = [tool(bindir, "tsk_gettimes")]
        if args.password:
            argv += ["-k", args.password]
        if args.md5:
            argv.append("-m")
        argv.append(img)
        print("Walking every volume and file system (allocated and deleted entries) ...", flush=True)
        rc = run_to_file(argv, body, "tsk_gettimes")
        if not args.password and args.keys_file and Path(args.keys_file).exists():
            info = (out / "imageinfo.txt").read_text("utf-8", "replace").lower() if (out / "imageinfo.txt").exists() else ""
            if body.stat().st_size == 0 or "bitlocker" in info or "encrypt" in info:
                for k in [x.strip() for x in Path(args.keys_file).read_text("utf-8").splitlines() if x.strip()]:
                    print(f"Trying BitLocker recovery password found earlier: {k[:13]}…", flush=True)
                    trial = out / "bodyfile_try.txt"
                    run_to_file([argv[0], "-k", k] + argv[1:], trial, "tsk_gettimes (with key)")
                    if trial.stat().st_size > body.stat().st_size:
                        os.replace(trial, body)
                        print("  that key unlocked more of the image.", flush=True)
                        break
                    trial.unlink(missing_ok=True)
        if body.stat().st_size == 0:
            print("[error] tsk_gettimes produced no output: the image format or file system may not be supported, "
                  "or the volume is encrypted (supply the password).", flush=True)
            sys.exit(rc or 1)

    stats = build_tables(body, out)
    try:
        stats["partition_table"] = (out / "mmls.txt").read_text("utf-8", "replace").strip().splitlines()[:40]
    except OSError:
        pass
    (out / "summary.json").write_text(json.dumps(stats, indent=2), "utf-8")
    print(f"Done: {stats['files']} files, {stats['dirs']} folders, {stats['deleted']} deleted entries, "
          f"{stats['events']} timeline events across {len(stats['volumes'])} volume(s).", flush=True)


if __name__ == "__main__":
    main()
