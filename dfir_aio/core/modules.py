"""Analysis modules: which tool runs on which evidence, and how its command line is built."""
from __future__ import annotations

import glob
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import tools
from .case import Case
from .config import MODULES_DIR, settings
from .detect import detect
from .jobs import Job, Step

ALL_TYPES = {"ios_ffs", "ios_backup", "android_ffs", "ufdr", "disk_image", "logical_image", "memory",
             "windows_triage", "computer_fs", "macos_fs", "media", "evtx", "archive", "folder", "file", "velociraptor"}
# macos_fs is readable when it is a folder/zip (a mounted Fuji volume or Fuji's .zip); an unmounted .dmg (kind=image) is not
READABLE = ALL_TYPES - {"disk_image", "logical_image", "memory", "velociraptor"}

DISSECT_DEFAULT = ("users,prefetch,amcache.applications,evtx,runkeys,services,shimcache,userassist,"
                   "shellbags,usb,lnk,recyclebin,tasks,browser.history,browser.downloads,browser.cookies,"
                   "browser.extensions,browser.passwords,sru.network_data,sru.network_connectivity,"
                   "sru.application,sru.application_timeline,usnjrnl,commandhistory,"
                   "bam,activitiescache,mru.recentdocs,mru.opensave,mru.lastvisited,mru.run,"
                   "startupinfo,notifications.wpndatabase,wer,firewall.logs,"
                   "remoteaccess.logs,remoteaccess.incoming,rdpcache.paths")
VOL_DEFAULT = {
    "windows": "windows.info,windows.pslist,windows.pstree,windows.cmdline,windows.netscan,windows.svcscan,windows.malfind",
    "linux": "linux.pslist,linux.pstree,linux.bash,linux.sockstat,linux.malfind",
    "mac": "mac.pslist,mac.pstree,mac.bash,mac.netstat,mac.malfind",
}
CLIP_TAGS = ("a screenshot of a text message conversation; a screenshot of a social media app; a photo of a "
             "document or ID card; a photo of a firearm; a photo of cash or money; a photo of drugs or pills; "
             "a photo of a vehicle or license plate; a map or GPS screenshot; a selfie; a photo of a computer screen")


@dataclass
class Module:
    id: str
    name: str
    tool: str
    applies: set
    description: str
    view: str                    # html | table | search | media | transcripts | log
    options: list = field(default_factory=list)
    default: bool = False        # pre-ticked when it applies


MODULES = [
    Module("ileapp", "iLEAPP — iOS artifacts", "ileapp",
           {"ios_ffs", "ios_backup", "ufdr", "disk_image", "logical_image", "archive", "macos_fs"},
           "Messages, calls, locations, app usage, KnowledgeC, photos metadata and hundreds more iOS artifacts.",
           "html", [{"key": "itunes_password", "label": "Backup password (encrypted backups)", "type": "password"},
                    {"key": "timezone", "label": "Report timezone", "type": "text", "default": "UTC"}], True),
    Module("aleapp", "ALEAPP — Android artifacts", "aleapp",
           {"android_ffs", "ufdr", "disk_image", "logical_image", "archive"},
           "SMS/MMS, call logs, Chrome, Google apps, Wi-Fi, usage stats, Samsung artifacts and more.", "html", [], True),
    Module("dleapp", "DLEAPP — computer / desktop artifacts", "dleapp",
           {"disk_image", "logical_image", "windows_triage", "computer_fs", "macos_fs", "folder", "archive"},
           "Desktop Logs Events And Protobuf Parser: Windows, macOS and Linux computer artifacts from folders, "
           "disk images and triage collections.", "html", [], True),
    Module("rleapp", "RLEAPP — warrant returns & cloud exports", "rleapp",
           {"folder", "archive", "computer_fs", "macos_fs", "disk_image", "logical_image", "windows_triage", "ufdr"},
           "Returns Logs Events And Protobuf Parser: Google/Apple/Meta/Snapchat warrant returns and cloud exports.",
           "html", []),
    Module("spectacular", "SpecTacular — Meta smart glasses", "spectacular",
           {"ios_ffs", "android_ffs", "ufdr", "archive", "folder"},
           "Identifiers and media linked to Meta (Ray-Ban) smart glasses from the companion app.", "html"),
    Module("keychain", "Keychain — DYFYK (iOS) + GrayKey", "dyfyk",
           {"ios_ffs", "ios_backup", "ufdr", "archive", "folder"},
           "On a Cellebrite full file system / AFU extraction, copies the encrypted keychain "
           "(extra/KeychainDump/backup_keychain_v2.plist) and decrypts it with DYFYK; on a GrayKey "
           "extraction, surfaces the already-decrypted keychain plist and passwords list. Writes a report "
           "(opens from Tool reports) and adds the entries to Mobile Artifacts.", "html", [], True),
    Module("dfx", "DFX — DVR video carving (Beta Testing)", "dfx",
           {"dvr_e01"},
           "DVR Forensic Extractor: carves video from a DVR / NVR hard-drive E01 by signature "
           "(Dahua DHAV, Hikvision, MP4 / AVI / MKV, ASF). Writes an HTML report, carve_log.csv and one file "
           "per carved clip. Pre-release — validate signatures before casework.", "html",
           [{"key": "sig", "label": "Signature (blank = all enabled)", "type": "text", "default": ""},
            {"key": "dry_run", "label": "Dry run (log what would be carved, copy nothing)", "type": "bool",
             "default": False}], True),
    Module("metaai", "Meta AI app — IWMSAN (Ray-Ban Meta glasses)", "builtin",
           {"ios_ffs", "ios_backup", "android_ffs", "ufdr", "archive", "folder"},
           "IWMSAN parser for the Meta AI / Ray-Ban Meta glasses app (iOS + Android, old & new versions): linked Meta AI accounts decoded from the blob in "
           "com.stellaapp.fxlinkedaccountsstore.plist, prompts in MetaAI-log files, glasses/case serials, firmware and "
           "SKU (iOS namespace plists), StellaDatabase capture + user_profile, companion-AR chat cache and FFLogger "
           "wearable_device records (Android). Produces an HTML report (opens from Tool reports) and a KMZ of glasses media locations.", "html", [], True),
    Module("gleapp", "GLEAPP — media triage", "gleapp", ALL_TYPES - {"memory", "evtx", "velociraptor"},
           "Hash, de-duplicate and catalogue every image/video; EXIF and GPS; video key frames; known-hash matching "
           "(Project VIC / NSRL / CSV); exact and near-duplicate stacks; optional face/skin screening. Results open in "
           "the Media page's GLEAPP gallery.", "html",
           [{"key": "keyframes", "label": "Key frames per video", "type": "number", "default": 6},
            {"key": "workers", "label": "Worker processes", "type": "number", "default": 4},
            {"key": "cluster_threshold", "label": "Near-duplicate threshold (pHash distance)", "type": "number",
             "default": 8},
            {"key": "screen", "label": "Face / skin screening", "type": "bool", "default": True},
            {"key": "stage", "label": "Copy media into the case (self-contained; slower, uses disk)", "type": "bool",
             "default": False},
            {"key": "find_members", "label": "Look for other RAID member images beside a disk image", "type": "bool",
             "default": True},
            {"key": "hashsets", "label": "Known-hash lists to load first (one file per line: .json/.csv/.txt/VIC)",
             "type": "textarea", "default": ""},
            {"key": "hashset_kind", "label": "Those lists are", "type": "select",
             "choices": ["known", "known-good", "other"], "default": "known"},
            {"key": "password_file", "label": "Image / BitLocker password file (optional)", "type": "path"},
            {"key": "formats", "label": "Report formats (space separated: csv json html kml md5 vic lava)",
             "type": "text", "default": "html csv json kml"},
            {"key": "scope", "label": "Report scope", "type": "select",
             "choices": ["all", "categorized", "uncategorized", "flags"], "default": "all"}], True),
    Module("clip", "AI image index — CLIP ViT-L/14 + UnivFD", "ai", READABLE,
           "Index photos and video frames for plain-English search, auto-tag forensic categories and score how "
           "likely each image is AI-generated (UnivFD).", "media",
           [{"key": "video_frames", "label": "Frames sampled per video", "type": "number", "default": 4},
            {"key": "tags", "label": "Auto-tag categories (separated by ;)", "type": "textarea", "default": CLIP_TAGS}]),
    Module("whisper", "Transcribe audio/video — Whisper large-v3-turbo", "ai", READABLE,
           "Offline speech-to-text for voice notes, recordings and videos, with timestamps and language detection.",
           "transcripts",
           [{"key": "language", "label": "Language (blank = auto-detect)", "type": "text", "default": ""},
            {"key": "min_seconds", "label": "Skip files shorter than (seconds)", "type": "number", "default": 1}]),
    Module("search", "Keyword / regex search", "builtin", READABLE,
           "Search every file's raw bytes for words or patterns, in both UTF-8 and UTF-16 (Windows/SQLite text).",
           "search",
           [{"key": "terms", "label": "Search terms (one per line)", "type": "textarea", "default": ""},
            {"key": "regex", "label": "Treat terms as regular expressions", "type": "bool", "default": False},
            {"key": "case", "label": "Case sensitive", "type": "bool", "default": False}]),
    Module("inventory", "File inventory + hashes", "builtin", READABLE,
           "List every file with size, dates, detected type and MD5/SHA-256; flags extension mismatches.", "table",
           [{"key": "hash", "label": "Hash files (slower)", "type": "bool", "default": True}], True),
    Module("yara", "YARA scan", "yara", READABLE,
           "Scan files with the YARA rules in your rules folder (set in Settings).", "table",
           [{"key": "rules", "label": "Rules folder or file (blank = Settings)", "type": "path", "default": ""}]),
    Module("dissect", "Dissect — computer artifacts", "dissect",
           {"disk_image", "windows_triage", "computer_fs", "macos_fs", "logical_image"},
           "Event logs, prefetch, Amcache, Shimcache, UserAssist, shellbags, USB history, LNK, recycle bin, scheduled "
           "tasks, browser history and shell history straight from the image.", "table",
           [{"key": "functions", "label": "Dissect functions (comma separated)", "type": "textarea",
             "default": DISSECT_DEFAULT}], True),
    Module("winartifacts", "Windows registry — USB devices & installed programs", "builtin",
           {"disk_image", "logical_image", "windows_triage", "computer_fs", "folder"},
           "Parses the Windows registry hives (SYSTEM, SOFTWARE, NTUSER.DAT, Amcache) for USB devices (make, model, "
           "serial number, VID/PID, first/last connected, last removed, user) and the list of installed programs.",
           "table", [], True),
    Module("regripper", "RegRipper — registry plugins (Harlan Carvey)", "regripper",
           {"disk_image", "logical_image", "windows_triage", "computer_fs", "folder"},
           "Runs RegRipper (rip.exe) with the matching profile against every registry hive in the image "
           "(SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT, USRCLASS.DAT, Amcache) and shows the per-hive plugin "
           "reports. Run the Sleuth Kit file listing first so the hives are catalogued.", "html", [], False),
    Module("hindsight", "Hindsight — browser forensics (Ryan Benson)", "hindsight",
           {"disk_image", "logical_image", "windows_triage", "computer_fs", "folder"},
           "Runs Hindsight on Chromium-family browser profiles (Chrome, Edge, Brave, Vivaldi, "
           "Chromium) for the artifacts Dissect doesn't cover: Local / Session Storage, Preferences, "
           "extension detail and a unified web-activity timeline. Run the Sleuth Kit file listing "
           "first so the profiles are catalogued.", "table", [], False),
    Module("macapt", "mac_apt — macOS & APFS artifacts (Yogesh Khatri)", "macapt",
           {"macos_fs", "disk_image", "logical_image"},
           "Comprehensive macOS / APFS parsing with mac_apt: reads a Fuji .dmg/.sparseimage, an E01 / raw Mac "
           "image, or a mounted macOS volume and runs 60+ plugins into a database. Handles the Apple container "
           "natively — no mounting needed.", "table",
           [{"key": "password", "label": "Volume password / recovery key (encrypted APFS)", "type": "password"}], False),
    Module("iped", "IPED — process & analyze evidence (Brazilian Federal Police)", "iped",
           {"disk_image", "logical_image", "ios_ffs", "ios_backup", "android_ffs", "ufdr",
            "windows_triage", "computer_fs", "macos_fs", "folder", "archive", "dvr_e01"},
           "Pick an evidence item and IPED processes it (Frankenstein runs 'iped.exe -d <evidence> "
           "-o <case>' from IPED's folder); its analysis GUI then opens for review (search, gallery, "
           "timeline, categories, bookmarks). Reopen the case later with iped.exe -r, or IPED-SearchApp "
           "in the case folder. Locate iped.exe on the Tools page first.", "log", [], False),
    Module("useractivity", "User activity — event logs (logons, power, USB)", "builtin",
           {"disk_image", "logical_image", "windows_triage", "computer_fs", "folder"},
           "LastActivityView-style timelines from the Windows event logs: logons & logoffs (user, time, type, "
           "source), power on / off / restart (with the user logged in at the time), RDP, account changes, service "
           "installs and process creation.", "table", [], True),
    Module("encryption", "Encryption detector", "builtin",
           {"disk_image", "logical_image", "windows_triage", "computer_fs", "macos_fs", "folder", "archive"},
           "Finds encrypted volumes (BitLocker, LUKS) and encrypted / password-protected files (VeraCrypt/TrueCrypt "
           "containers, Office, PDF, ZIP, 7-Zip, RAR, PGP/GPG, KeePass) by signature and entropy.", "table", [], True),
    Module("extract", "Extract files from image — Dissect", "dissect", {"disk_image", "logical_image"},
           "Copy a folder out of a disk image (e.g. the Users folder). The extracted folder is added as new evidence "
           "so the search, AI and media modules can run on it.", "log",
           [{"key": "src", "label": "Folder inside the image", "type": "text", "default": "sysvol/Users"}]),
    Module("tsk", "The Sleuth Kit — file listing, deleted files & timeline", "sleuthkit",
           {"disk_image"},
           "Partition table, every file on every volume (including deleted entries and APFS pools), and a sorted "
           "MACB timeline of all file system timestamps.", "table",
           [{"key": "password", "label": "BitLocker / volume password (if encrypted)", "type": "password"},
            {"key": "md5", "label": "MD5 every file (slow)", "type": "bool", "default": False}], True),
    Module("tsk_recover", "The Sleuth Kit — recover deleted files", "sleuthkit", {"disk_image"},
           "Copy deleted (unallocated) files out of every volume. The recovered folder is added as new evidence so "
           "search, inventory, AI and transcription can run on it.", "log",
           [{"key": "all", "label": "Export all files, not just deleted ones", "type": "bool", "default": False}]),
    Module("bitlocker", "BitLocker key search", "builtin", ALL_TYPES - {"memory", "velociraptor"},
           "Find BitLocker recovery key files, .BEK startup keys and 48-digit recovery passwords (checksum-validated) "
           "with their key IDs - directly inside E01/raw images (via The Sleuth Kit), extractions and folders. Valid "
           "keys are saved for unlocking BitLocker volumes in the other tools.", "table",
           [{"key": "max_kb", "label": "Read text/office files up to (KB)", "type": "number", "default": 1024}], False),
    Module("volatility", "Volatility 3 — memory analysis", "volatility3", {"memory"},
           "Processes, process tree, command lines, network connections, services and injected code.", "table",
           [{"key": "os", "label": "Memory image OS", "type": "select", "choices": ["windows", "linux", "mac"],
             "default": "windows"},
            {"key": "plugins", "label": "Plugins (comma separated, blank = defaults for the OS)", "type": "textarea",
             "default": ""}], True),
    Module("velociraptor", "Velociraptor collection — import results", "builtin", {"velociraptor"},
           "Read every artifact result in the collection (results/*.json) into the case artifact database.",
           "table", [], True),
    Module("sigma", "Sigma hunt on event logs — Chainsaw", "chainsaw", {"evtx", "windows_triage", "folder", "computer_fs"},
           "Run the SigmaHQ rule set over .evtx logs and list detections by severity.", "table", [], False),
]
BY_ID = {m.id: m for m in MODULES}


def applicable(ev: dict) -> list[dict]:
    out = []
    statuses = {t["id"]: t for t in tools.status_all()}
    for m in MODULES:
        if ev["type"] not in m.applies:
            continue
        if m.id in ("search", "inventory", "yara", "clip", "whisper") and ev.get("kind") == "image":
            continue
        st = statuses.get(m.tool, {"installed": True, "name": "Built in"})
        ready = bool(st.get("installed"))
        if m.id == "sigma":
            ready = ready and tools.resolve("sigma")["installed"]
        out.append({"id": m.id, "name": m.name, "description": m.description, "tool": m.tool,
                    "tool_name": tools.BY_ID[m.tool].name if m.tool in tools.BY_ID else "Built in", "ready": ready, "options": m.options,
                    "default": m.default, "view": m.view})
    return out


def _py(script: str) -> str:
    return str(MODULES_DIR / script)


def _ev_args(ev: dict) -> list[str]:
    return ["--evidence", ev["path"], "--kind", ev.get("kind") or "", "--etype", ev["type"]]


def build_job(case: Case, ev: dict, mid: str, opts: dict) -> Job:
    m = BY_ID[mid]
    t = tools.resolve(m.tool) if m.tool in tools.BY_ID else {"installed": True}
    if not t["installed"]:
        raise RuntimeError(f"{tools.BY_ID[m.tool].name} isn't installed yet. Install it from the Tools page.")
    outdir = case.output_dir(ev["id"], mid)
    short = m.name.split(" — ")
    title = f"{short[0]}: {short[1]} on {ev['id']} {ev['name']}" if m.tool in ("sleuthkit", "dissect") and len(short) > 1 \
        else f"{short[0]} on {ev['id']} {ev['name']}"
    job = Job(title=title, module=mid, evidence=ev["id"], outdir=outdir, options=_redact(opts))
    cache = str(case.root / "cache")
    path = ev["path"]
    ltype = ev.get("details", {}).get("leapp_type") or "fs"

    if mid in ("ileapp", "aleapp", "rleapp", "dleapp"):
        lt = ltype if ltype in ("fs", "tar", "zip", "gz", "raw") else "fs"
        if mid in ("ileapp", "aleapp") and ltype == "itunes":
            lt = "itunes"
        # git-python checkout -> [venv python, script, ...]; portable/frozen build -> run the exe directly
        argv = ([t["python"], t["path"]] if t.get("python") else [t["path"]]) + \
            ["-t", lt, "-i", path, "-o", str(outdir)]
        if mid == "ileapp":
            if opts.get("itunes_password"):
                argv += ["--itunes_password", opts["itunes_password"]]
            argv += ["-tz", opts.get("timezone") or settings.get("timezone") or "UTC"]
        job.steps.append(Step(argv, m.name, cwd=str(Path(t["path"]).parent)))
    elif mid == "spectacular":
        job.steps.append(Step([t["python"], t["path"], path, str(outdir / "report")], m.name,
                              cwd=str(Path(t["path"]).parent)))
    elif mid == "metaai":
        iwmsan_py = str(MODULES_DIR.parent / "vendor" / "iwmsan" / "iwmsan.py")
        ci = case.info()
        job.steps.append(Step([sys.executable, iwmsan_py, path, "-o", str(outdir),
                               "--case", ci.get("number") or "", "--examiner", ci.get("examiner") or "",
                               "--exhibit", ev.get("exhibit") or ""], m.name))
    elif mid == "keychain":
        ci = case.info()
        job.steps.append(Step([sys.executable, _py("keychain_run.py"),
                               "--evidence", path, "--kind", ev.get("kind") or "", "--etype", ev["type"],
                               "-o", str(outdir),
                               "--case", ci.get("number") or "", "--examiner", ci.get("examiner") or "",
                               "--exhibit", ev.get("exhibit") or ""], m.name))
    elif mid == "dfx":
        argv = [t["path"], "carve", path, str(outdir)]
        if opts.get("sig"):
            argv += ["--sig", str(opts["sig"]).strip()]
        if opts.get("dry_run"):
            argv += ["--dry-run"]
        job.steps.append(Step(argv, m.name))
    elif mid == "regripper":
        job.steps.append(Step([sys.executable, _py("regripper_run.py"), "--case", str(case.root),
                               "--ev", ev["id"], "--out", str(outdir), "--bin", t["path"]], m.name))
    elif mid == "hindsight":
        job.steps.append(Step([sys.executable, _py("hindsight_run.py"), "--case", str(case.root),
                               "--ev", ev["id"], "--out", str(outdir)], m.name))
    elif mid == "macapt":
        ext = Path(path).suffix.lower()
        if ev.get("kind") in ("dir", "fs"):
            itype = "MOUNTED"
        elif ext == ".dmg":
            itype = "DMG"
        elif ext == ".sparseimage":
            itype = "SPARSE"
        elif ext in (".e01", ".ex01"):
            itype = "E01"
        elif ext == ".vmdk":
            itype = "VMDK"
        else:
            itype = "DD"
        argv = [t["python"], t["path"], itype, path, "-o", str(outdir)]
        if opts.get("password"):
            argv += ["-p", opts["password"]]
        argv.append("ALL")
        job.steps.append(Step(argv, m.name))
    elif mid == "iped":
        if not t.get("installed"):
            raise RuntimeError("Locate IPED (iped.exe) on the Tools page first.")
        ipeddir = str(Path(t["path"]).parent)
        job.steps.append(Step([t["path"], "-d", path, "-o", str(outdir / "case")], m.name, cwd=ipeddir))
    elif mid == "winartifacts":
        job.steps.append(Step([sys.executable, _py("winartifacts_run.py"), "--case", str(case.root),
                               "--ev", ev["id"], "--out", str(outdir)], m.name))
    elif mid == "useractivity":
        job.steps.append(Step([sys.executable, _py("useractivity_run.py"), "--case", str(case.root),
                               "--ev", ev["id"], "--out", str(outdir)], m.name))
    elif mid == "encryption":
        argv = [sys.executable, _py("encryption_run.py"), "--case", str(case.root), "--ev", ev["id"],
                "--out", str(outdir)]
        if ev.get("kind") == "image":
            ts = tools.resolve("sleuthkit")
            if ts["installed"]:
                argv += ["--tsk-bin", str(Path(ts["path"]).parent)]
        job.steps.append(Step(argv, m.name))
    elif mid == "gleapp":
        gcase = outdir / "gleapp_case"
        gs = tools.gleapp_source()
        if not gs:
            raise RuntimeError("Batch GLEAPP processing needs GLEAPP's source install (Tools → GLEAPP → Install). "
                               "The packaged GLEAPP.exe only opens its window: use Media triage (GLEAPP) instead.")
        t = {"python": gs["python"], "path": gs["entry"]}
        base = [t["python"], t["path"], "-c", str(gcase), "--examiner", case.examiner]
        if opts.get("password_file"):
            base += ["--password-file", opts["password_file"]]
        cwd = str(Path(t["path"]).parent)
        job.steps.append(Step(base + ["init", "--name", f"{case.info().get('number', '')} {ev['id']}"],
                              "create GLEAPP case", cwd=cwd, optional=True))
        for hs in [h.strip().strip('"') for h in (opts.get("hashsets") or "").splitlines() if h.strip()]:
            job.steps.append(Step(base + ["hashset", hs, "--kind", opts.get("hashset_kind") or "known"],
                                  f"load hash list {Path(hs).name}", cwd=cwd, optional=True))
        ingest = base + ["ingest", path, "--keyframes", str(int(opts.get("keyframes") or 6)),
                         "--workers", str(int(opts.get("workers") or 4)),
                         "--cluster-threshold", str(int(opts.get("cluster_threshold") or 8))]
        if opts.get("screen") is False:
            ingest.append("--no-screen")
        if opts.get("stage"):
            ingest.append("--stage")
        if opts.get("find_members") is False:
            ingest.append("--no-find-members")
        job.steps.append(Step(ingest, "GLEAPP ingest + process", cwd=cwd))
        fmts = [f for f in (opts.get("formats") or "html csv json kml").replace(",", " ").split()
                if f in ("csv", "json", "html", "kml", "md5", "vic", "lava")] or ["html", "csv", "json"]
        job.steps.append(Step(base + ["report", "--format", *fmts, "--scope", opts.get("scope") or "all"],
                              "GLEAPP report", cwd=cwd, optional=True))
        job.result["gleapp_case"] = str(gcase)
    elif mid == "clip":
        tags = opts.get("tags") or CLIP_TAGS
        job.steps.append(Step([t["python"], _py("clip_index.py"), *_ev_args(ev), "--out", str(outdir),
                               "--cache", cache, "--frames", str(int(opts.get("video_frames") or 4)),
                               "--device", settings.get("ai_device"), "--tags", tags], m.name))
    elif mid == "whisper":
        job.steps.append(Step([t["python"], _py("whisper_run.py"), *_ev_args(ev), "--out", str(outdir),
                               "--cache", cache, "--language", opts.get("language") or settings.get("whisper_language") or "",
                               "--min-seconds", str(opts.get("min_seconds") or 1),
                               "--device", settings.get("ai_device")], m.name))
    elif mid == "search":
        terms = [x for x in (opts.get("terms") or "").splitlines() if x.strip()]
        if not terms:
            raise ValueError("Enter at least one search term.")
        tf = outdir / "terms.json"
        tf.write_text(json.dumps(terms), "utf-8")
        argv = [sys.executable, _py("search.py"), *_ev_args(ev), "--out", str(outdir), "--terms-file", str(tf),
                "--max-mb", str(settings.get("search_max_file_mb"))]
        if opts.get("regex"):
            argv.append("--regex")
        if opts.get("case"):
            argv.append("--case")
        job.steps.append(Step(argv, m.name))
        job.title = f"Search {', '.join(terms)[:40]} in {ev['id']}"
    elif mid == "inventory":
        argv = [sys.executable, _py("inventory.py"), *_ev_args(ev), "--out", str(outdir)]
        if opts.get("hash", True):
            argv.append("--hash")
        job.steps.append(Step(argv, m.name))
    elif mid == "yara":
        rules = opts.get("rules") or settings.get("yara_rules")
        if not rules:
            raise ValueError("Set a YARA rules folder in Settings (or in this module's options).")
        job.steps.append(Step([sys.executable, _py("yara_scan.py"), *_ev_args(ev), "--out", str(outdir),
                               "--rules", rules, "--max-mb", str(settings.get("search_max_file_mb"))], m.name))
    elif mid == "dissect":
        bindir = Path(t["path"]).parent
        tq = str(bindir / Path(t["path"]).name)
        ti = str(bindir / Path(t["path"]).name.replace("target-query", "target-info"))
        job.steps.append(Step([ti, "-J", path], "target-info", stdout_file=str(outdir / "target-info.jsonl"),
                              optional=True))
        for fn in [f.strip() for f in (opts.get("functions") or DISSECT_DEFAULT).replace("\n", ",").split(",") if f.strip()]:
            job.steps.append(Step([tq, "-q", "-f", fn, "-j", path], f"dissect {fn}",
                                  stdout_file=str(outdir / f"{fn}.jsonl"), optional=True))
        job.steps.append(_drop_empty(outdir))
    elif mid == "extract":
        bindir = Path(t["path"]).parent
        tfs = str(bindir / Path(t["path"]).name.replace("target-query", "target-fs"))
        dest = outdir / "extracted"
        dest.mkdir(exist_ok=True)
        src = opts.get("src") or "sysvol/Users"
        job.steps.append(Step([tfs, path, "cp", src, "-o", str(dest)], f"extract {src}"))

        def register(job, log, dest=dest, src=src):
            info = detect(str(dest))
            e = case.add_evidence(str(dest), info["type"], info["kind"], name=f"{ev['name']} :: {src}",
                                  source="derived", parent=ev["id"], size=info["size"],
                                  details={"leapp_type": info["leapp_type"], "label": info["label"]})
            log.write(f"Registered extracted files as {e['id']} ({info['label']})\n")
            job.result["derived"] = e["id"]
        job.on_done = register
    elif mid == "velociraptor":
        job.options["collection"] = path
        job.steps.append(lambda job, log: log.write(f"Collection: {path}\n"))
    elif mid == "tsk":
        argv = [sys.executable, _py("tsk_run.py"), "--bin", str(Path(t["path"]).parent), "--evidence", path,
                "--out", str(outdir)]
        if opts.get("password"):
            argv += ["--password", opts["password"]]
        else:
            found = []
            for j in case.jobs(2000):
                kp = Path(j["outdir"] or "") / "keys.txt"
                if j["module"] == "bitlocker" and j["status"] == "done" and kp.exists():
                    found += [k for k in kp.read_text("utf-8").split() if k and k not in found]
            if found:
                kf = outdir / "bitlocker_keys_to_try.txt"
                kf.write_text("\n".join(found), "utf-8")
                argv += ["--keys-file", str(kf)]
        if opts.get("md5"):
            argv.append("--md5")
        job.steps.append(Step(argv, m.name))
    elif mid == "tsk_recover":
        rec = outdir / "recovered"
        rec.mkdir(exist_ok=True)
        bindir = str(Path(t["path"]).parent)
        argv = [sys.executable, _py("tsk_recover_run.py"), "--bin", bindir,
                "--image", path, "--out", str(rec)]
        if opts.get("all"):
            argv.append("--all")
        job.steps.append(Step(argv, "tsk_recover"))

        def register_rec(job, log, rec=rec):
            n = sum(1 for _ in rec.rglob("*") if _.is_file())
            log.write(f"{n} file(s) recovered\n")
            if not n:
                return
            info = detect(str(rec))
            what = "all files" if opts.get("all") else "deleted files"
            e = case.add_evidence(str(rec), info["type"], info["kind"], name=f"{ev['name']} :: recovered {what}",
                                  source="derived", parent=ev["id"], size=info["size"],
                                  details={"leapp_type": info["leapp_type"], "label": info["label"]})
            log.write(f"Registered recovered files as {e['id']} ({info['label']})\n")
            job.result["derived"] = e["id"]
        job.on_done = register_rec
    elif mid == "bitlocker":
        argv = [sys.executable, _py("bitlocker_scan.py"), *_ev_args(ev), "--out", str(outdir),
                "--max-kb", str(int(opts.get("max_kb") or 1024))]
        if ev.get("kind") == "image":
            ts = tools.resolve("sleuthkit")
            if not ts["installed"]:
                raise RuntimeError("Searching inside a disk image needs The Sleuth Kit (Tools page).")
            argv += ["--tsk-bin", str(Path(ts["path"]).parent)]
        job.steps.append(Step(argv, m.name))
    elif mid == "volatility":
        osn = opts.get("os") or "windows"
        plugins = [p.strip() for p in ((opts.get("plugins") or VOL_DEFAULT[osn]).replace("\n", ",")).split(",") if p.strip()]
        for p in plugins:
            job.steps.append(Step([t["path"], "-q", "-r", "jsonl", "-f", path, p], f"vol {p}",
                                  stdout_file=str(outdir / f"{p}.jsonl"), optional=True))
        job.steps.append(_drop_empty(outdir))
    elif mid == "sigma":
        cs = Path(t["path"])
        rules = tools.resolve("sigma")["path"]
        mapping = cs.parent / "mappings" / "sigma-event-logs-all.yml"
        job.steps.append(Step([str(cs), "hunt", path, "-s", str(Path(rules) / "rules"), "--mapping", str(mapping),
                               "--csv", "--output", str(outdir / "detections"), "--skip-errors"], "chainsaw hunt",
                              cwd=str(cs.parent)))
    else:
        raise ValueError(mid)

    if m.view == "html":
        job.on_done = job.on_done or _find_html
    return job


def _redact(opts: dict) -> dict:
    return {k: ("***" if "password" in k else v) for k, v in opts.items()}


def _drop_empty(outdir: Path):
    def run(job, log):
        n = 0
        for f in outdir.glob("*.jsonl"):
            if f.stat().st_size == 0:
                f.unlink()
            else:
                n += 1
        log.write(f"\n{n} result file(s) with data.\n")
    return run


def _find_html(job, log):
    cands = []
    for pat in ("**/index.html", "**/*report*.html", "**/*.html"):
        cands = sorted(glob.glob(str(job.outdir / pat), recursive=True), key=len)
        if cands:
            break
    if cands:
        job.result["entry"] = cands[0]
        log.write(f"Report: {cands[0]}\n")


def outputs_for(case: Case) -> list[dict]:
    """Every finished job with what to open."""
    res = []
    for j in case.jobs(1000):
        if j["status"] != "done":
            continue
        m = BY_ID.get(j["module"])
        out = Path(j["outdir"] or "")
        entry = (j.get("result") or {}).get("entry") if isinstance(j.get("result"), dict) else None
        files = []
        if out.exists():
            for f in sorted(out.rglob("*")):
                if f.is_file() and f.suffix.lower() in (".jsonl", ".csv") and "cache" not in f.parts:
                    files.append(str(f))
        res.append({"job": j["id"], "title": j["title"], "module": j["module"], "view": m.view if m else "log",
                    "aut": (j.get("result") or {}).get("aut") if isinstance(j.get("result"), dict) else None,
                    "evidence": j["evidence"], "outdir": str(out), "entry": entry, "files": files[:200],
                    "ended": j["ended"]})
    return res
