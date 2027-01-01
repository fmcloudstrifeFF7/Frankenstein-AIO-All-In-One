"""Evidence hashing (runs as an in-process job step)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from .case import Case

SEGMENT_EXT = (".e", ".s", ".l")   # .E01 .E02 ... / .S01 / .L01


def _segments(p: Path) -> list[Path]:
    """All segments of a split image (E01/E02..., .001/.002...), else just the file."""
    suf = p.suffix.lower()
    if len(suf) == 4 and suf[1] in "esl" and suf[2:].isdigit():
        stem = p.with_suffix("")
        out = []
        for f in sorted(p.parent.iterdir()):
            fs = f.suffix.lower()
            if f.with_suffix("") == stem and len(fs) == 4 and fs[1] == suf[1] and (fs[2:].isdigit() or fs[2:].isalpha()):
                out.append(f)
        return out or [p]
    if suf[1:].isdigit() and len(suf) == 4:
        stem = p.with_suffix("")
        out = [f for f in sorted(p.parent.iterdir()) if f.with_suffix("") == stem and f.suffix[1:].isdigit()]
        return out or [p]
    return [p]


def hash_file(path: Path, log=None, label="") -> tuple[str, str, str]:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    total = path.stat().st_size
    done = 0
    nxt = 0.0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            done += len(chunk)
            if log and total and done / total >= nxt:
                log.write(f"  {label}{path.name}: {done * 100 // total}%\n")
                nxt += 0.1
    return md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest()


def hash_evidence_step(case: Case, eid: str):
    def run(job, log):
        ev = case.evidence(eid)
        p = Path(ev["path"])
        case.update_evidence(eid, hash_status="hashing")
        if p.is_file():
            segs = _segments(p)
            if len(segs) == 1:
                m, s1, s2 = hash_file(p, log)
                case.update_evidence(eid, md5=m, sha1=s1, sha256=s2, hash_status="verified at ingest")
                log.write(f"MD5    {m}\nSHA1   {s1}\nSHA256 {s2}\n")
                case.log("EVIDENCE HASHED", f"{eid} MD5 {m} SHA256 {s2}")
            else:
                rows, comb = [], hashlib.sha256()
                for sp in segs:
                    m, s1, s2 = hash_file(sp, log)
                    rows.append({"file": sp.name, "md5": m, "sha1": s1, "sha256": s2})
                    comb.update(f"{sp.name}\t{s2}\n".encode())
                d = dict(ev["details"])
                d["segments"] = rows
                case.update_evidence(eid, details=d, md5=rows[0]["md5"], sha1=rows[0]["sha1"], sha256=comb.hexdigest(),
                                     hash_status=f"{len(segs)} segments hashed (SHA256 = manifest of segment hashes)")
                (job.outdir / "segment_hashes.txt").write_text(
                    "".join(f"{r['file']}\t{r['md5']}\t{r['sha1']}\t{r['sha256']}\n" for r in rows), "utf-8")
                case.log("EVIDENCE HASHED", f"{eid} {len(segs)} segments, manifest SHA256 {comb.hexdigest()}")
        else:
            manifest = job.outdir / "file_hashes.tsv"
            comb = hashlib.sha256()
            n = 0
            with open(manifest, "w", encoding="utf-8") as mf:
                mf.write("relative_path\tsize\tmd5\tsha256\n")
                for dirpath, dirnames, filenames in os.walk(p):
                    dirnames.sort()
                    for fn in sorted(filenames):
                        fp = Path(dirpath) / fn
                        if fp.is_symlink():
                            continue
                        try:
                            m, _, s2 = hash_file(fp)
                        except OSError as e:
                            log.write(f"[warn] {fp}: {e}\n")
                            continue
                        rel = str(fp.relative_to(p)).replace("\\", "/")
                        mf.write(f"{rel}\t{fp.stat().st_size}\t{m}\t{s2}\n")
                        comb.update(f"{rel}\t{s2}\n".encode("utf-8"))
                        n += 1
                        if n % 2000 == 0:
                            log.write(f"  {n} files hashed\n")
            case.update_evidence(eid, sha256=comb.hexdigest(), hash_status=f"folder manifest of {n} files")
            log.write(f"{n} files. Manifest SHA256 {comb.hexdigest()}\nPer-file hashes: {manifest}\n")
            case.log("EVIDENCE HASHED", f"{eid} folder manifest ({n} files) SHA256 {comb.hexdigest()}")
        job.result["entry"] = None
    return run
