"""Data Options / Process Evidence: one dialog decides what runs on the waiting data sources, in order,
so the evidence is read once and every view (File Types, Deleted & Carved, Media Analysis, Refined
Results, Search, the report) works from the same processed data.

Per evidence item (job "Process <id>"): file catalog with signature typing (+ hashing), deleted files,
carving of unallocated space (disk images), then the artifact parsers that fit the evidence type
(separate jobs: iLEAPP / ALEAPP / SpecTacular / TSK / Dissect / Volatility / ...).
Case level (job "Media analysis", waits for the above): refined media set -> GLEAPP -> Scan Photos ->
OCR -> speech-to-text -> local AI check.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from . import catalog, localai, mediaset, modules, tools
from .config import MODULES_DIR, settings
from .jobs import Job, Step, runner

PHOTO_CHECKS = [("nudity", "Skin / nudity"), ("weapons", "Weapons"), ("firearms", "Firearms"), ("ai_generated", "AI-generated"),
                ("documents", "Documents"), ("receipts", "Receipts"), ("ids", "ID cards and passports"),
                ("screenshots", "Screenshots"), ("cash", "Cash and bank cards"), ("currency", "Currency / banknotes"),
                ("credit_cards", "Credit / bank cards"), ("atms", "ATMs"), ("keypads", "Keypads"), ("drugs", "Drugs"),
                ("vehicles", "Vehicles"), ("plates", "License plates"), ("maps", "Maps and locations"),
                ("people", "People"), ("children", "Children"), ("teenagers", "Teenagers"), ("adults", "Adults"),
                ("babies", "Babies / infants"), ("body_parts", "Body parts"), ("underwear", "Underwear / lingerie"),
                ("masks", "Masks / face coverings"), ("military", "Military uniforms"), ("phones", "Phones"),
                ("computers", "Computers & laptops"), ("handwriting", "Handwriting"), ("buildings", "Buildings"),
                ("fire", "Fire / flames"), ("outdoors", "Outdoor scenes"),
                ("duplicates", "Near-duplicate pictures")]

OPTIONS = [
    # key, label, group, default, needs
    ("catalog", "File system listing, file types by signature, extension mismatches (automatic for every data source)", "Files", True, None),
    ("hash", "File hashing (MD5 / SHA-1 / SHA-256) (automatic for every data source)", "Files", True, None),
    ("deleted", "Deleted files (MFT / directory entries marked deleted)", "Files", True, "image"),
    ("carve", "Carve JPEG, PNG, GIF, PDF and ZIP/Office from unallocated space", "Files", True, "image"),
    ("artifacts", "Artifacts: the parsers that fit each source (iLEAPP, ALEAPP, SpecTacular, Sleuth Kit, Dissect, "
                  "Volatility, Velociraptor, Chainsaw ...)", "Artifacts", True, None),
    ("scan", "Media: Scan Photos (AI checks below) — or run it later from Media Analysis", "Media", False, "ai"),
    ("ocr", "Media: read text in pictures and PDFs (OCR) — or later: Media Analysis → Read text & speech", "Media", False, "ai"),
    ("speech", "Media: speech-to-text (Whisper) for audio and video — or later from Media Analysis", "Media", False, "ai"),
    ("aicheck", "Media: check photo-scan hits with the local AI model (Ollama)", "Media", False, "ollama"),
]
PRESETS = {
    "everything": {k: True for k, *_ in OPTIONS},
    "suggested": {k: d for k, _, _, d, _ in OPTIONS},
    "quick": {"catalog": True, "hash": True, "deleted": True, "carve": False, "artifacts": True,
              "scan": False, "ocr": False, "speech": False, "aicheck": False},
}
SKIP_IN_ARTIFACTS = {"inventory", "clip", "whisper", "gleapp", "search", "tsk_recover", "extract", "yara", "bitlocker"}


def describe(case) -> dict:
    st = {t["id"]: t for t in tools.status_all()}
    evs = case.evidence_list()
    done = {}
    con = catalog.connect(case)
    if con:
        done = {r["ev"]: dict(r) for r in con.execute("SELECT * FROM runs")}
        con.close()
    have = {"image": any(e.get("kind") == "image" for e in evs), "gleapp": st.get("gleapp", {}).get("installed"),
            "ai": st.get("ai", {}).get("installed"), "ollama": True,
            "tsk": st.get("sleuthkit", {}).get("installed")}
    return {"options": [{"key": k, "label": l, "group": g, "default": d, "needs": n,
                         "available": (n is None or bool(have.get(n))) and (k not in ("deleted", "carve") or bool(have["tsk"]))}
                        for k, l, g, d, n in OPTIONS],
            "presets": PRESETS, "checks": [{"key": k, "label": l} for k, l in PHOTO_CHECKS],
            "last": settings.get("data_options") or {}, "processed": done,
            "evidence": [{"id": e["id"], "name": e["name"], "type": e["type"], "kind": e.get("kind"),
                          "label": e["details"].get("label") or e["type"], "processed": done.get(e["id"])} for e in evs],
            "gleapp_defaults": {"keyframes": 6, "workers": 4, "cluster_threshold": 8, "screen": True, "hashsets": "",
                                "hashset_kind": "known"}}


def _wait_for(case, ids):
    def wait(job, log):
        if not ids:
            return
        log.write(f"Waiting for the processing jobs {', '.join('#' + str(i) for i in ids)} to finish ...\n")
        log.flush()
        while True:
            if getattr(job, "cancelled", False):
                raise RuntimeError("cancelled")
            sts = [(case.job(i) or {}).get("status") for i in ids]
            if all(s in ("done", "failed", "cancelled", "interrupted") for s in sts):
                log.write("Processing finished; starting media analysis.\n")
                return
            time.sleep(2)
    return wait


def _tsk_bin() -> str:
    t = tools.resolve("sleuthkit")
    return str(Path(t["path"]).parent) if t["installed"] else ""


def catalog_step(case, ev, opts, carved=False, path=None, ev_id=None) -> Step:
    argv = [sys.executable, str(MODULES_DIR / "catalog_run.py"), "--db", str(catalog.db_path(case)),
            "--evidence", path or ev["path"], "--ev-id", ev_id or ev["id"], "--kind", "dir" if carved else (ev.get("kind") or ""),
            "--etype", "folder" if carved else ev["type"]]
    if opts.get("hash", True):
        argv.append("--hash")
    if carved:
        argv.append("--carved")
    if ev.get("kind") == "image" and not carved:
        argv += ["--tsk-bin", _tsk_bin()]
    return Step(argv, f"file catalog{' of carved files' if carved else ''}")


def process(case, ev_ids: list[str], opts: dict, media_opts: dict | None = None) -> dict:
    settings.update({"data_options": opts})
    jobs, errors, catalog_jobs = [], [], []
    for eid in ev_ids:
        ev = case.evidence(eid)
        if not ev:
            continue
        ev_catalog_jid = None
        if ev["type"] == "macos_fs" and ev.get("kind") == "image":
            errors.append(f"{eid}: this Fuji acquisition is a compressed .dmg that DFIR-AIO can't open directly. "
                          f"Mount the .dmg as a drive (double-click it on a Mac, or use a tool such as Paragon APFS "
                          f"for Windows / apfs-fuse / Arsenal Image Mounter), then add the mounted volume folder as a "
                          f"data source. If you still have Fuji's .zip output, add that instead.")
            continue
        if ev["type"] == "memory" or ev.get("kind") == "image" and ev["type"] == "logical_image":
            pass
        elif ev["type"] == "velociraptor":
            pass
        else:
            opts["catalog"] = opts["hash"] = True          # always: File Types relies on it
            done = _cataloged(case, eid)
            want_carve = bool(opts.get("carve")) and ev.get("kind") == "image"
            if ev.get("kind") == "image" and not _tsk_bin():
                errors.append(f"{eid}: install The Sleuth Kit (Tools) to process disk images")
            elif done and not want_carve:
                pass                                          # listed and hashed when it was added
            elif done and want_carve:
                job = Job(f"Process {eid} {ev['name']}: carving", "catalog", eid, case.output_dir(eid, "catalog"), options=opts)
                out = case.root / "carved" / eid
                job.steps.append(Step([sys.executable, str(MODULES_DIR / "carve_run.py"), "--evidence", ev["path"],
                                       "--out", str(out), "--tsk-bin", _tsk_bin(),
                                       "--scope", opts.get("carve_scope") or "all", "--meta", str(job.outdir)],
                                      "carve unallocated space"))
                job.steps.append(_register_carved(case, ev, out, opts))
                jid = runner.submit(job)
                jobs.append(jid)
                catalog_jobs.append(jid)
                ev_catalog_jid = jid
            else:
                job = Job(f"Process {eid} {ev['name']}: files, types{', hashes' if opts.get('hash', True) else ''}"
                          f"{', carving' if opts.get('carve') and ev.get('kind') == 'image' else ''}",
                          "catalog", eid, case.output_dir(eid, "catalog"), options=opts)
                job.steps.append(catalog_step(case, ev, opts))
                if opts.get("carve") and ev.get("kind") == "image":
                    out = case.root / "carved" / eid
                    job.steps.append(Step([sys.executable, str(MODULES_DIR / "carve_run.py"), "--evidence", ev["path"],
                                           "--out", str(out), "--tsk-bin", _tsk_bin(),
                                           "--scope", opts.get("carve_scope") or "all", "--meta", str(job.outdir)],
                                          "carve unallocated space"))
                    job.steps.append(_register_carved(case, ev, out, opts))
                jid = runner.submit(job)
                jobs.append(jid)
                catalog_jobs.append(jid)
                ev_catalog_jid = jid
        if opts.get("artifacts", True):
            for m in modules.applicable(ev):
                if m["id"] in SKIP_IN_ARTIFACTS or not m["default"] or not m["ready"]:
                    continue
                if m["id"] == "tsk" and opts.get("catalog"):
                    pass                      # still useful: MACB timeline into Refined Results
                try:
                    defaults = {o["key"]: o.get("default") for o in m["options"]}
                    mjob = modules.build_job(case, ev, m["id"], defaults)
                    # these read the file catalog, so they must wait for this evidence's catalog job
                    if m["id"] in ("winartifacts", "encryption", "useractivity") and ev_catalog_jid:
                        mjob.steps.insert(0, _wait_for(case, [ev_catalog_jid]))
                    jobs.append(runner.submit(mjob))
                except Exception as e:  # noqa: BLE001
                    errors.append(f"{m['name']} on {eid}: {e}")
    if catalog_jobs or any(opts.get(k) for k in ("scan", "ocr", "speech", "aicheck")):
        try:                                   # always: refined media set + photo EXIF after the file catalog
            jobs.append(media_job(case, opts, media_opts or {}, after=catalog_jobs))
        except Exception as e:  # noqa: BLE001
            errors.append(f"Media analysis: {e}")
    case.log("PROCESS EVIDENCE", f"{', '.join(ev_ids)} options={json.dumps(opts, sort_keys=True)}")
    return {"jobs": jobs, "errors": errors}


def _cataloged(case, eid) -> bool:
    con = catalog.connect(case)
    if not con:
        return False
    try:
        r = con.execute("SELECT files FROM runs WHERE ev=?", (eid,)).fetchone()
        if not r:
            return False
        # a run that catalogued 0 files (e.g. an unrecognised partition layout) is treated as not done,
        # so fixing the parser and re-processing re-catalogs it instead of skipping
        if (r[0] or 0) > 0:
            return True
        n = con.execute("SELECT COUNT(*) FROM files WHERE ev=?", (eid,)).fetchone()
        return bool(n and n[0])
    except Exception:  # noqa: BLE001
        return False
    finally:
        con.close()


def auto_catalog(case, ev: dict) -> list[int]:
    """Every data source gets its file system listing and hashes as soon as it is added, so File Types,
    File System, Keyword Search and Hash Sets work without opening Data Options."""
    if ev["type"] == "macos_fs" and ev.get("kind") == "image":
        return []                 # a Fuji .dmg (compressed APFS/HFS): mount it and add the mounted volume / Fuji's .zip
    if ev["type"] in ("memory", "velociraptor", "logical_image") or (ev.get("kind") == "image" and not _tsk_bin()):
        return []
    opts = {"catalog": True, "hash": True}
    job = Job(f"File listing + hashes: {ev['id']} {ev['name']}", "catalog", ev["id"], case.output_dir(ev["id"], "catalog"),
              options=opts)
    job.steps.append(catalog_step(case, ev, opts))
    jid = runner.submit(job)
    return [jid, media_job(case, {}, {}, after=[jid])]


def _register_carved(case, ev, out: Path, opts):
    def run(job, log):
        files = [p for p in out.iterdir() if p.is_file() and p.suffix.lower() not in (".jsonl", ".json")] if out.exists() else []
        if not files:
            log.write("Nothing carved.\n")
            return
        existing = next((e for e in case.evidence_list() if e["path"] == str(out)), None)
        if existing:
            cev = existing
        else:
            cev = case.add_evidence(str(out), "folder", "dir", name=f"(carved) {ev['name']}", source="carved",
                                    parent=ev["id"], size=sum(p.stat().st_size for p in files),
                                    details={"label": f"Carved files from {ev['id']}", "carved_from": ev["id"]})
        log.write(f"{len(files)} carved files registered as {cev['id']} {cev['name']}\n")
        step = catalog_step(case, cev, opts, carved=True)
        rc = runner._exec(job, step, log)
        if rc != 0:
            raise RuntimeError("catalog of carved files failed")
    return run


def media_dirs(case) -> dict:
    r = mediaset.root(case)
    return {"media": mediaset.media_dir(case), "scan": r / "scan", "ocr": r / "ocr", "speech": r / "speech",
            "docs": r / "docs", "gleapp": mediaset.gleapp_case(case)}


def media_job(case, opts: dict, mopts: dict, after=None) -> int:
    settings.update({"media_options": mopts})
    d = media_dirs(case)
    ai = tools.resolve("ai")
    # if launched on its own (e.g. "Scan selected"), still wait for any catalog/carve job that is building the
    # file catalog right now — running the media-set build against a catalog.db that's being written causes
    # "database is locked" stalls.
    wait_ids = list(after or [])
    if not wait_ids:
        wait_ids = [j["id"] for j in case.jobs(500)
                    if j["module"] in ("catalog", "carve") and j["status"] in ("running", "queued")]
    # Two independent operator actions: MEDIA (pictures/video from the media set) and DOCUMENTS (PDF/Word/Excel/
    # CSV/text/RTF from the file catalog). Either can run on its own.
    media_ops = any(opts.get(k) for k in ("scan", "ocr", "speech"))
    doc_ops = bool(opts.get("documents"))
    labels = [x for x, k in (("Scan Photos", "scan"), ("picture OCR", "ocr"), ("speech-to-text", "speech"),
                             ("local AI check", "aicheck"), ("documents", "documents")) if opts.get(k)]
    job = Job("Media analysis: " + (", ".join((["media set + photo EXIF"] if media_ops else []) + labels) or "media set"),
              "media", None, mediaset.root(case) / "jobs", options={**opts, **mopts})
    folders = [f for f in (mopts.get("media_folders") or []) if f]
    cats = ["Pictures", "Videos"] + (["Audio"] if opts.get("speech") else [])
    # PDF OCR needs the AI engine; office/text extraction does not. Media scan/ocr/speech need AI.
    if (media_ops or doc_ops) and not ai["installed"] and media_ops:
        raise RuntimeError("The AI models aren't installed (Tools → AI models).")
    # ---- MEDIA: pictures & video ----
    # Build the media set whenever extracted folders were chosen, even if no Scan/OCR/Speech check is
    # ticked (the "fast scan" modal promises it will "just build the media set"). Previously this was gated
    # behind media_ops, so a folder scan with nothing ticked silently built 0 rows.
    if folders or media_ops:
        if folders:
            # Fast path: index media a parser (iLEAPP/ALEAPP/...) already extracted to disk - no image extraction,
            # and no wait on the file catalog. Original recovery paths come from the parser's LAVA database.
            job.steps.append(lambda j, log: mediaset.build_from_folders(case, log, folders, cats=cats))
        else:
            job.steps.append(_wait_for(case, wait_ids))
            job.steps.append(lambda j, log: mediaset.build(case, log, cats=cats))
        job.steps.append(lambda j, log: mediaset.build_exif(case, log))
    if opts.get("scan"):
        checks = list(mopts.get("checks") or [])
        if not checks:
            job.steps.append(lambda j, log: log("Scan Photos skipped: no image checks were selected. "
                                                "Tick the media types to scan for under 'Scan Photos — checks'."))
        else:
            job.steps.append(Step([ai["python"], str(MODULES_DIR / "media_scan.py"), "--media", str(d["media"]),
                                   "--out", str(d["scan"]), "--checks", ",".join(checks),
                                   "--frames", str(int(mopts.get("frames") or 5)), "--device", settings.get("ai_device")],
                                  "Scan Photos", env={"DFIR_AI_MODELS": str(tools.ai_models_dir())}))
    if opts.get("ocr"):  # text in the media set's PICTURES only
        lst = d["ocr"] / "items.jsonl"
        job.steps.append(lambda j, log: _ocr_list(case, lst, mopts, log))
        job.steps.append(Step([ai["python"], str(MODULES_DIR / "ocr_run.py"), "--list", str(lst), "--out", str(d["ocr"])],
                              "OCR (pictures)"))
    # ---- DOCUMENTS: PDF (OCR) + Word/Excel/PowerPoint/CSV/text/RTF (stdlib), from the file catalog ----
    if doc_ops:
        plst = d["ocr"] / "pdf_items.jsonl"
        job.steps.append(lambda j, log: _pdf_list(case, plst, mopts, log))
        if ai["installed"]:
            job.steps.append(Step([ai["python"], str(MODULES_DIR / "ocr_run.py"), "--list", str(plst), "--out", str(d["ocr"]),
                                   "--results", "docs_pdf.jsonl", "--done", "docs_pdf_done.txt"], "Read PDFs (text + OCR)"))
        else:
            job.steps.append(lambda j, log: log("PDF text skipped: the AI models aren't installed (Tools → AI models). "
                                                "Word/Excel/CSV/text documents are still read below."))
        dlst = d["ocr"] / "doc_items.jsonl"
        job.steps.append(lambda j, log: _doc_list(case, dlst, mopts, log))
        job.steps.append(Step([ai["python"] if ai["installed"] else sys.executable,
                               str(MODULES_DIR / "doc_text_run.py"), "--list", str(dlst), "--out", str(d["ocr"])],
                              "Read recovered documents (Word/Excel/CSV/text)"))
    if opts.get("speech"):
        job.steps.append(Step([ai["python"], str(MODULES_DIR / "whisper_run.py"), "--evidence", str(d["media"]),
                               "--kind", "dir", "--etype", "folder", "--out", str(d["speech"]),
                               "--cache", str(case.root / "cache"),
                               "--language", settings.get("whisper_language") or "", "--min-seconds", "1",
                               "--device", settings.get("ai_device")], "speech-to-text (Whisper)",
                              env={"DFIR_AI_MODELS": str(tools.ai_models_dir())}))
    if opts.get("aicheck"):
        checks = list(mopts.get("checks") or [])
        ms = float(mopts.get("min_score") or 50)
        if not checks:
            job.steps.append(lambda j, log: log("Local AI check skipped: no image checks were selected."))
        else:
            job.steps.append(lambda j, log: localai.run(d["scan"], d["media"], [c for c in checks if c in localai.QUESTIONS],
                                                        ms, log, j))
    return runner.submit(job)


def _ocr_list(case, lst: Path, mopts: dict, log):
    """Pictures from the media set (optionally only those Scan Photos called screenshots / documents / IDs / maps).
    PDFs and other documents are handled separately by the Documents action (_pdf_list / _doc_list)."""
    lst.parent.mkdir(parents=True, exist_ok=True)
    md = mediaset.media_dir(case)
    con = catalog.connect(case)
    if not con:
        raise RuntimeError("Process the evidence first (no file catalog yet).")
    con.execute(mediaset.MANIFEST)
    pics = [dict(r) for r in con.execute("SELECT * FROM media_set WHERE category='Pictures'")]
    only = mopts.get("ocr_scope") == "textlike"
    if only:
        sdb = media_dirs(case)["scan"] / "scan.db"
        if sdb.exists():
            import sqlite3
            s = sqlite3.connect(sdb)
            keep = {r[0] for r in s.execute("SELECT i.rel FROM scores sc JOIN items i ON i.id=sc.item WHERE sc.chk IN "
                                             "('screenshots','documents','ids','maps','cash') AND sc.score>=40")}
            s.close()
            pics = [p for p in pics if p["rel"] in keep]
    with open(lst, "w", encoding="utf-8") as f:
        for p in pics:
            f.write(json.dumps({"key": "m:" + p["rel"], "path": str(md / p["rel"]), "kind": "image", "ev": p["ev"],
                                "display": p["path"], "deleted": p["deleted"], "carved": p["carved"]}) + "\n")
    con.close()
    log.write(f"OCR list: {len(pics)} pictures\n")


def _pdf_list(case, lst: Path, mopts: dict, log):
    """Recovered PDFs from the file catalog (AIO's File Types index), with their real device paths. OS/system
    PDFs (app bundles, frameworks) are skipped as non-evidential."""
    from . import fsview
    lst.parent.mkdir(parents=True, exist_ok=True)
    con = catalog.connect(case)
    if not con:
        raise RuntimeError("Process the evidence first (no file catalog yet).")
    excl = [e.lower() for e in getattr(catalog, "MEDIA_EXCLUDE", [])]
    pdfs = [dict(r) for r in con.execute("SELECT * FROM files WHERE type='PDF' AND size>0")]
    evc = {}
    n = 0
    with open(lst, "w", encoding="utf-8") as f:
        for r in pdfs:
            if excl and any(k in ("/" + (r["path"] or "").lower().replace("\\", "/")) for k in excl):
                continue
            ev = evc.get(r["ev"]) or evc.setdefault(r["ev"], case.evidence(r["ev"]))
            try:
                lp = fsview.materialize(case, ev, r["node"])
            except Exception as e:  # noqa: BLE001
                log.write(f"[warn] {r['ev']}:{r['path']}: {e}\n")
                continue
            f.write(json.dumps({"key": f"f:{r['id']}", "path": str(lp), "kind": "pdf", "ev": r["ev"],
                                "display": r["path"], "deleted": r["deleted"], "carved": r["carved"]}) + "\n")
            n += 1
    con.close()
    log.write(f"PDF list: {n} recovered PDFs from the file catalog (system PDFs skipped)\n")


DOC_EXTS = ("docx", "xlsx", "pptx", "rtf", "csv", "tsv", "txt")


def _doc_list(case, lst: Path, mopts: dict, log):
    """Recovered documents (Word/Excel/PowerPoint/CSV/text/RTF) from the file catalog (AIO's File Types index) -
    their real device paths, system files excluded. These are read from the original extraction, not the parser."""
    from . import fsview
    lst.parent.mkdir(parents=True, exist_ok=True)
    con = catalog.connect(case)
    if not con:
        raise RuntimeError("Process the evidence first (no file catalog yet).")
    excl = [e.lower() for e in getattr(catalog, "MEDIA_EXCLUDE", [])]
    like = " OR ".join(["lower(path) LIKE ?"] * len(DOC_EXTS))
    rows = [dict(r) for r in con.execute(f"SELECT * FROM files WHERE ({like}) AND size>0",
                                         tuple(f"%.{e}" for e in DOC_EXTS))]
    evc = {}
    n = 0
    with open(lst, "w", encoding="utf-8") as f:
        for r in rows:
            pl = "/" + (r["path"] or "").lower().replace("\\", "/")
            if excl and any(k in pl for k in excl):
                continue
            ext = pl.rsplit(".", 1)[-1] if "." in pl else ""
            ev = evc.get(r["ev"]) or evc.setdefault(r["ev"], case.evidence(r["ev"]))
            try:
                lp = fsview.materialize(case, ev, r["node"])
            except Exception as e:  # noqa: BLE001
                log.write(f"[warn] {r['ev']}:{r['path']}: {e}\n")
                continue
            f.write(json.dumps({"key": f"d:{r['id']}", "path": str(lp), "kind": "doc", "ext": ext, "ev": r["ev"],
                                "display": r["path"], "deleted": r["deleted"], "carved": r["carved"]}) + "\n")
            n += 1
    con.close()
    log.write(f"Document list: {n} recovered documents from the file catalog (system files skipped)\n")
