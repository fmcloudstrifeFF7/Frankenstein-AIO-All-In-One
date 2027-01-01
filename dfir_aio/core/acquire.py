"""Acquisition: iPhone backups (pymobiledevice3), Android pulls (adb), drive imaging (FTK Imager)."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
from pathlib import Path

from . import tools
from .case import Case, safe_name
from .config import IS_WINDOWS
from .detect import detect
from .jobs import Job, Step

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
NOWIN = 0x08000000 if IS_WINDOWS else 0


def _run(argv, timeout=60) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout, creationflags=NOWIN,
                           stdin=subprocess.DEVNULL)
        return p.returncode, ANSI.sub("", (p.stdout + p.stderr).decode("utf-8", "replace"))
    except FileNotFoundError:
        return 127, f"Program not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, "Timed out"


def _need(tid: str) -> str:
    info = tools.resolve(tid)
    if not info["installed"]:
        raise RuntimeError(f"{tools.BY_ID[tid].name} is not installed/located yet. See the Tools page.")
    return info["path"]


def is_admin() -> bool:
    if not IS_WINDOWS:
        import os
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _acq_dir(case: Case, name: str) -> Path:
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    d = case.root / "acquisitions" / f"{safe_name(name)}_{stamp}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _register(case: Case, path: Path, name: str, extra: dict | None = None, log=None) -> dict:
    info = detect(str(path))
    details = {"leapp_type": info["leapp_type"], "label": info["label"], **(extra or {})}
    e = case.add_evidence(info["path"], info["type"], info["kind"], name=name, source="acquired",
                          size=info["size"], details=details)
    if log:
        log.write(f"Registered as evidence {e['id']} ({info['label']})\n")
    return e


# ---------------- iOS ----------------

def ios_devices() -> dict:
    exe = _need("pymobiledevice3")
    rc, out = _run([exe, "usbmux", "list"], 45)
    devs = []
    m = re.search(r"\[.*\]", out, re.S)
    if m:
        try:
            devs = json.loads(m.group(0))
        except json.JSONDecodeError:
            pass
    return {"devices": devs, "raw": out if not devs else "", "rc": rc}


def ios_backup_job(case: Case, udid: str, name: str) -> Job:
    exe = _need("pymobiledevice3")
    d = _acq_dir(case, name or f"iPhone_{udid[-6:]}")
    job = Job(f"iOS backup {name or udid}", "acquire_ios", None, d, options={"udid": udid})
    base = ["--udid", udid] if udid else []
    job.steps.append(Step([exe, "lockdown", "info", *base], "device info", stdout_file=str(d / "device_info.json"),
                          optional=True))
    job.steps.append(Step([exe, "backup2", "backup", "--full", str(d / "backup"), *base], "full backup"))

    def done(job, log):
        mdb = sorted((d / "backup").rglob("Manifest.db"))
        target = mdb[0].parent if mdb else d / "backup"
        info = {}
        try:
            info = json.loads(ANSI.sub("", (d / "device_info.json").read_text("utf-8", "replace")))
        except Exception:
            pass
        extra = {k: info.get(k) for k in ("DeviceName", "ProductType", "ProductVersion", "SerialNumber",
                                          "UniqueDeviceID") if info.get(k)}
        case.log("ACQUISITION", f"iOS backup of {extra.get('DeviceName', udid)} -> {target}")
        job.result["evidence"] = _register(case, target, name or extra.get("DeviceName") or "iOS backup", extra, log)["id"]
    job.on_done = done
    return job


# ---------------- Android ----------------

def android_devices() -> dict:
    exe = _need("adb")
    rc, out = _run([exe, "devices", "-l"], 30)
    devs = []
    for line in out.splitlines():
        if not line.strip() or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            d = {"serial": parts[0], "state": parts[1]}
            for p in parts[2:]:
                if ":" in p:
                    k, v = p.split(":", 1)
                    d[k] = v
            devs.append(d)
    return {"devices": devs, "raw": out if not devs else "", "rc": rc}


def android_pull_job(case: Case, serial: str, name: str, paths: list[str], bugreport: bool) -> Job:
    exe = _need("adb")
    d = _acq_dir(case, name or f"Android_{serial}")
    job = Job(f"Android pull {name or serial}", "acquire_android", None, d, options={"serial": serial, "paths": paths})
    s = ["-s", serial]
    job.steps.append(Step([exe, *s, "shell", "getprop"], "device properties", stdout_file=str(d / "getprop.txt"),
                          optional=True))
    job.steps.append(Step([exe, *s, "shell", "pm", "list", "packages", "-f", "-i", "-U"], "installed packages",
                          stdout_file=str(d / "packages.txt"), optional=True))
    job.steps.append(Step([exe, *s, "shell", "dumpsys", "account"], "accounts", stdout_file=str(d / "accounts.txt"),
                          optional=True))
    data = d / "data"
    data.mkdir()
    for p in paths or ["/sdcard/"]:
        rel = p.strip("/").replace("/", "_") or "root"
        dest = data / rel
        dest.mkdir(parents=True, exist_ok=True)
        job.steps.append(Step([exe, *s, "pull", "-a", p, str(dest)], f"pull {p}", optional=True))
    if bugreport:
        job.steps.append(Step([exe, *s, "bugreport", str(d / "bugreport.zip")], "bug report", optional=True))

    def done(job, log):
        props = {}
        try:
            for l in (d / "getprop.txt").read_text("utf-8", "replace").splitlines():
                m = re.match(r"\[(.+?)\]: \[(.*)\]", l)
                if m and m.group(1) in ("ro.product.manufacturer", "ro.product.model", "ro.build.version.release",
                                        "ro.serialno", "ro.build.fingerprint"):
                    props[m.group(1)] = m.group(2)
        except Exception:
            pass
        case.log("ACQUISITION", f"Android logical pull of {serial} -> {data}")
        ids = [_register(case, data, name or props.get("ro.product.model") or f"Android {serial}", props, log)["id"]]
        if (d / "bugreport.zip").exists():
            ids.append(_register(case, d / "bugreport.zip", f"{name or serial} bugreport", props, log)["id"])
        job.result["evidence"] = ids
    job.on_done = done
    return job


# ---------------- FTK Imager ----------------

def ftk_drives() -> dict:
    exe = _need("ftkimager")
    rc, out = _run([exe, "--list-drives"], 60)
    drives = []
    for line in out.splitlines():
        m = re.match(r"\s*(\\\\\.\\PHYSICALDRIVE\d+|/dev/\S+|[A-Z]:\\?)\s*-?\s*(.*)", line.strip())
        if m:
            drives.append({"source": m.group(1), "label": m.group(2).strip()})
    return {"drives": drives, "raw": out, "admin": is_admin(), "rc": rc}


def ftk_help() -> str:
    exe = _need("ftkimager")
    return _run([exe, "--help"], 30)[1]


def ftk_image_job(case: Case, o: dict) -> Job:
    exe = _need("ftkimager")
    source = (o.get("source") or "").strip()
    if not source:
        raise ValueError("Choose a source drive or image.")
    name = safe_name(o.get("name") or "image")
    dest_dir = Path(o.get("dest") or _acq_dir(case, name))
    dest_dir.mkdir(parents=True, exist_ok=True)
    base = dest_dir / name
    info = case.info()
    argv = [exe, source, str(base)]
    fmt = o.get("format") or "e01"
    if fmt == "e01":
        argv += ["--e01", "--compress", str(o.get("compress", 6))]
    if o.get("frag"):
        argv += ["--frag", str(o["frag"])]
    for flag, key, default in (("--case-number", "case_number", info.get("number", "")),
                               ("--evidence-number", "evidence_number", ""),
                               ("--description", "description", ""),
                               ("--examiner", "examiner", case.examiner),
                               ("--notes", "notes", "")):
        v = (o.get(key) or default or "").strip()
        if v:
            argv += [flag, v]
    if o.get("verify", True):
        argv.append("--verify")
    if o.get("extra"):
        import shlex
        argv += shlex.split(o["extra"], posix=not IS_WINDOWS)
    job = Job(f"FTK Imager: {source} -> {name}", "acquire_ftk", None, dest_dir,
              options={k: v for k, v in o.items() if k != "extra"})
    job.steps.append(Step(argv, "ftkimager"))

    def done(job, log):
        made = sorted([p for p in dest_dir.iterdir() if p.name.lower().startswith(name.lower()) and
                       p.suffix.lower() in (".e01", ".001", ".dd", ".raw", ".s01", ".aff")])
        if not made:
            log.write("[warn] image file not found after imaging\n")
            return
        img = made[0]
        hashes = {}
        for txt in dest_dir.glob("*.txt"):
            t = txt.read_text("utf-8", "replace")
            for algo in ("MD5", "SHA1"):
                m = re.search(rf"{algo} checksum:\s*([0-9a-fA-F]{{32,40}})", t)
                if m:
                    hashes[algo.lower()] = m.group(1).lower()
            if "verif" in t.lower():
                hashes["ftk_summary"] = str(txt)
        case.log("ACQUISITION", f"FTK Imager {source} -> {img} {hashes}")
        e = _register(case, img, o.get("name") or img.stem, {"ftk": hashes, "source": source}, log)
        if hashes.get("md5"):
            case.update_evidence(e["id"], md5=hashes.get("md5"), sha1=hashes.get("sha1", ""),
                                 hash_status="acquisition hash (FTK Imager)")
        job.result["evidence"] = e["id"]
    job.on_done = done
    return job


# ---------------------------------------------------------------- UFADE / ALEX (GUI acquisition tools)

def _snapshot(d: Path) -> dict:
    out = {}
    for p in d.rglob("*"):
        try:
            out[str(p)] = p.stat().st_size
        except OSError:
            pass
    return out


def _register_outputs(case: Case, d: Path, label: str, log) -> list:
    """Register what a GUI acquisition tool left in its working folder as evidence."""
    ids, taken = [], set()
    cands = []
    for p in sorted(d.rglob("*")):
        if any(str(p).startswith(t + os.sep) for t in taken):
            continue
        name = p.name.lower()
        if p.is_dir() and ((p / "Manifest.db").exists() or (p / "Manifest.plist").exists()):
            cands.append(p)                                  # iTunes-style backup folder
            taken.add(str(p))
        elif p.is_dir() and name.endswith(".logarchive"):
            cands.append(p)
            taken.add(str(p))
        elif p.is_file() and name.endswith((".zip", ".tar", ".tar.gz", ".tgz", ".ufdr", ".ab", ".7z")):
            if name.endswith("_log.zip"):
                continue
            cands.append(p)
    for p in cands:
        try:
            info = detect(str(p))
            e = case.add_evidence(info["path"], info["type"], info["kind"], name=f"{label}: {p.name}",
                                  source="acquired", size=info["size"],
                                  details={"leapp_type": info["leapp_type"], "label": info["label"], "tool": label})
            ids.append(e["id"])
            log.write(f"Registered {p.name} as {e['id']} ({info['label']})\n")
        except ValueError as ex:
            log.write(f"[skip] {p.name}: {ex}\n")
    if not ids:
        log.write("Nothing new to register. If you saved the extraction somewhere else, add it on the Evidence page.\n")
    return ids


def gui_tool_job(case: Case, tid: str, name: str) -> Job:
    exe = _need(tid)
    label = {"ufade": "UFADE", "alex": "ALEX"}[tid]
    d = _acq_dir(case, f"{label}_{name}" if name else label)
    job = Job(f"{label} acquisition{' ' + name if name else ''}", f"acquire_{tid}", None, d, options={"tool": tid})
    job.steps.append(lambda job, log: log.write(
        f"{label} is opening in its own window. Its working directory is set to this case folder:\n  {d}\n"
        f"Keep that folder when {label} asks for one, run the acquisitions you need, then close {label}.\n"
        f"Everything it saved is then added to Evidence automatically.\n"))
    job.steps.append(Step([exe], label, cwd=str(d), ok_codes=(0, 1)))

    def done(job, log):
        case.log("ACQUISITION", f"{label} session finished, output folder {d}")
        job.result["evidence"] = _register_outputs(case, d, label, log)
    job.on_done = done
    return job


# ---------------------------------------------------------------- Velociraptor live triage of this computer

VELO_DEFAULT = ["Generic.Client.Info", "Windows.System.Pslist", "Windows.Network.Netstat", "Windows.Sys.Users",
                "Windows.System.Services", "Windows.Sys.Programs", "Windows.Sys.StartupItems",
                "Windows.System.TaskScheduler", "Windows.Network.ArpCache", "Windows.Forensics.Prefetch"]


def velociraptor_job(case: Case, artifacts: list[str], args: list[str], name: str) -> Job:
    exe = _need("velociraptor")
    d = _acq_dir(case, name or "velociraptor_triage")
    out = d / "collection.zip"
    arts = [a.strip() for a in artifacts if a.strip()] or VELO_DEFAULT
    argv = [exe, "artifacts", "collect", *arts, "--output", str(out)]
    for a in args:
        if a.strip():
            argv += ["--args", a.strip()]
    job = Job(f"Velociraptor live triage ({len(arts)} artifacts)", "acquire_velociraptor", None, d,
              options={"artifacts": arts})
    job.steps.append(Step(argv, "velociraptor artifacts collect"))

    def done(job, log):
        if not out.exists():
            log.write("[warn] no collection.zip was produced\n")
            return
        case.log("ACQUISITION", f"Velociraptor live collection {', '.join(arts)} -> {out}")
        e = _register(case, out, name or "Velociraptor live triage", {"artifacts": arts}, log)
        job.result["evidence"] = e["id"]
    job.on_done = done
    return job
