"""Boot a disk image as a VMware VM (evidence-safe, best-effort). See core/vmimage.py for the design.

Flow: /api/vmboot/plan inspects the image (size, partition scheme, detected OS, VMware present, free space);
/api/vmboot/build runs a job that copies the image to a working raw disk with The Sleuth Kit's img_cat (the
evidence is only read), writes the VMDK descriptor, the .vmx and a boot-fix .bat, and optionally launches VMware.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from flask import jsonify, request

from .core import catalog, tools, vmimage
from .core.config import IS_WINDOWS
from .core.jobs import Job, runner
from .server import app, case, err

NOWIN = 0x08000000 if IS_WINDOWS else 0


def _ev(eid):
    e = case().evidence(eid)
    if not e:
        err("evidence not found")
    return e


def _tsk_bin() -> str:
    t = tools.resolve("sleuthkit")
    return str(Path(t["path"]).parent) if t["installed"] else ""


def _exe(binroot: str, n: str) -> str:
    return str(Path(binroot) / (n + (".exe" if IS_WINDOWS else "")))


def _image_size(ev: dict, binroot: str) -> int:
    """Raw size of the (possibly compressed/split) image in bytes, via TSK img_stat."""
    try:
        out = subprocess.run([_exe(binroot, "img_stat"), ev["path"]], capture_output=True,
                             creationflags=NOWIN).stdout.decode("utf-8", "replace")
        m = re.search(r"Size (?:of data )?in bytes:\s*(\d+)", out) or re.search(r"Size in bytes:\s*(\d+)", out)
        if m:
            return int(m.group(1))
    except Exception:  # noqa: BLE001
        pass
    # fall back to mmls total sectors * 512
    try:
        mm = subprocess.run([_exe(binroot, "mmls"), ev["path"]], capture_output=True,
                            creationflags=NOWIN).stdout.decode("utf-8", "replace")
        ends = [int(m.group(1)) for m in re.finditer(r"^\s*\d+:\s+\S+\s+\d+\s+(\d+)\s+\d+", mm, re.M)]
        if ends:
            return (max(ends) + 1) * 512
    except Exception:  # noqa: BLE001
        pass
    return int(ev.get("size") or 0)


def _partition_scheme(ev: dict, binroot: str) -> str:
    try:
        mm = subprocess.run([_exe(binroot, "mmls"), ev["path"]], capture_output=True,
                            creationflags=NOWIN).stdout.decode("utf-8", "replace")
        if "GUID Partition Table" in mm or "GPT" in mm:
            return "gpt"
        if "DOS Partition Table" in mm or "MBR" in mm:
            return "mbr"
    except Exception:  # noqa: BLE001
        pass
    return "mbr"


def _detect_os(c, ev: dict) -> str:
    """Best-guess OS name for the VMware guestOS, from the Identified Device cache if we have it."""
    cache = c.root / "device_ids.json"
    if cache.exists():
        try:
            d = json.loads(cache.read_text("utf-8"))
        except ValueError:
            d = {}
        for dv in d.get("devices", []):
            if dv.get("ev") != ev["id"]:
                continue
            first = {}
            for it in dv.get("items", []):
                first.setdefault(it["label"], it["value"])
            for k in ("macOS version", "Software version", "Build"):
                if first.get(k):
                    v = first[k]
                    if "mac" in k.lower():
                        return "macOS " + v
                    return "Windows " + v if v and v[0].isdigit() and "windows" not in v.lower() else v
            if first.get("Make / manufacturer", "").lower() == "apple":
                return "macOS"
    # fall back by evidence type
    if ev.get("type") == "macos_fs":
        return "macOS"
    return "Windows 10"


@app.get("/api/vmboot/plan")
def vmboot_plan():
    c = case()
    ev = _ev(request.args["ev"])
    if ev.get("kind") != "image":
        return err("Boot as VM works on disk images (E01 / raw / VMDK / VHD).")
    binroot = _tsk_bin()
    if not binroot:
        return err("The Sleuth Kit is needed to read the image (install it on the Tools page).")
    size = _image_size(ev, binroot)
    scheme = _partition_scheme(ev, binroot)
    osname = _detect_os(c, ev)
    pl = vmimage.plan(osname, scheme, size)
    try:
        free = shutil.disk_usage(c.root).free
    except OSError:
        free = 0
    return jsonify(ev=ev["id"], name=ev["name"], os=osname, scheme=scheme, size=size, plan=pl,
                   vmware=tools.resolve("vmware")["installed"], free=free, enough_space=free > size * 1.05,
                   guest_os_options=[
                       ["windows9-64", "Windows 10 / 11 (64-bit)"], ["windows8-64", "Windows 8 (64-bit)"],
                       ["windows7-64", "Windows 7 (64-bit)"], ["windows7-32", "Windows 7 (32-bit)"],
                       ["winxppro", "Windows XP"], ["ubuntu-64", "Linux (Ubuntu 64-bit)"],
                       ["otherlinux5-64", "Linux (other 64-bit)"], ["other-64", "Other (64-bit)"]])


def _convert_step(ev, binroot, flat, expected):
    def run(job, log):
        log.write(f"Copying the image to a working virtual disk (evidence is only read):\n  {ev['path']}\n  -> {flat}\n")
        log.write(f"About {expected / (1 << 30):.1f} GB. This does not modify the evidence.\n")
        log.flush()
        flat.parent.mkdir(parents=True, exist_ok=True)
        with open(flat, "wb") as out:
            p = subprocess.Popen([_exe(binroot, "img_cat"), ev["path"]], stdout=out,
                                 stderr=subprocess.PIPE, creationflags=NOWIN)
            job.proc = p
            import time
            last = 0
            while p.poll() is None:
                time.sleep(3)
                if getattr(job, "cancelled", False):
                    p.kill()
                    raise RuntimeError("cancelled")
                try:
                    done = flat.stat().st_size
                except OSError:
                    done = 0
                if expected and done - last >= (1 << 30):
                    log.write(f"  {done * 100 // expected}%  ({done >> 30} / {expected >> 30} GB)\n")
                    log.flush()
                    last = done
            if p.returncode not in (0, None):
                e = p.stderr.read().decode("utf-8", "replace")[-400:]
                raise RuntimeError(f"img_cat failed: {e}")
        log.write(f"Working disk ready: {flat.stat().st_size >> 30} GB\n")
    return run


def _write_vm_files(outdir, name, flat, size, pl, mem, cpus, persistent, autologon_user="", autologon_pw="",
                    autologon_domain="."):
    def run(job, log):
        desc = outdir / f"{name}.vmdk"
        desc.write_text(vmimage.flat_descriptor(flat.name, size, pl["adapter"]), "utf-8")
        vmx = outdir / f"{name}.vmx"
        vmx.write_text(vmimage.build_vmx(name, desc.name, pl["guestos"], pl["firmware"], mem, cpus,
                                         pl["controller"], persistent), "utf-8")
        # boot-fix helper: run after mounting the working .vmdk, only if the VM hits 0x7B
        bat = outdir / "boot-fix-if-needed.bat"
        bat.write_text(
            "@echo off\r\n"
            "REM Run this ONLY if the VM stops with 0x7B INACCESSIBLE_BOOT_DEVICE.\r\n"
            "REM Mount the working disk (" + desc.name + ") with FTK Imager/Arsenal/OSFMount, then pass the drive\r\n"
            "REM letter of its Windows partition, e.g.  boot-fix-if-needed.bat F:\r\n"
            "if \"%~1\"==\"\" (echo Usage: %~nx0 ^<mounted-windows-drive-letter^>  e.g. %~nx0 F: & exit /b 1)\r\n"
            "set SYS=%~1\\Windows\\System32\\config\\SYSTEM\r\n"
            "if not exist \"%SYS%\" (echo No Windows\\System32\\config\\SYSTEM on %~1 & exit /b 1)\r\n"
            "reg load HKLM\\DFIRAIO_SYS \"%SYS%\"\r\n"
            + "".join(f"reg add HKLM\\DFIRAIO_SYS\\{cs}\\Services\\{svc} /v Start /t REG_DWORD /d 0 /f\r\n"
                      for cs in ("ControlSet001", "ControlSet002") for svc in vmimage.BOOT_START_SERVICES)
            + "reg unload HKLM\\DFIRAIO_SYS\r\n"
            "echo Done. Unmount the disk and boot the VM again.\r\n", "utf-8")
        # auto-login helper: set Windows AutoAdminLogon on the working disk's SOFTWARE hive (applied offline,
        # before boot, to the working copy only). Takes the mounted Windows drive letter; username/password
        # are baked in from Data Options, or can be passed as %2 / %3.
        alog = outdir / "auto-login-setup.bat"
        u = (autologon_user or "%~2").replace('"', "")
        pw = (autologon_pw or "%~3").replace('"', "")
        dom = (autologon_domain or ".").replace('"', "")
        alog.write_text(
            "@echo off\r\n"
            "REM Enable Windows auto-logon in the VM so it signs in without the password prompt.\r\n"
            "REM 1) Mount the working disk (" + desc.name + ") WRITABLE (Arsenal Image Mounter, OSFMount write-cache,\r\n"
            "REM    or FTK Imager write) 2) run:  auto-login-setup.bat <windows-drive> [username] [password]\r\n"
            "if \"%~1\"==\"\" (echo Usage: %~nx0 ^<mounted-windows-drive-letter^> [username] [password]  e.g. %~nx0 F: Administrator & exit /b 1)\r\n"
            "set SW=%~1\\Windows\\System32\\config\\SOFTWARE\r\n"
            "if not exist \"%SW%\" (echo No Windows\\System32\\config\\SOFTWARE on %~1 & exit /b 1)\r\n"
            "reg load HKLM\\DFIRAIO_SW \"%SW%\"\r\n"
            "set WL=HKLM\\DFIRAIO_SW\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\r\n"
            "reg add \"%WL%\" /v AutoAdminLogon /t REG_SZ /d 1 /f\r\n"
            f"reg add \"%WL%\" /v DefaultUserName /t REG_SZ /d \"{u}\" /f\r\n"
            f"reg add \"%WL%\" /v DefaultDomainName /t REG_SZ /d \"{dom}\" /f\r\n"
            f"reg add \"%WL%\" /v DefaultPassword /t REG_SZ /d \"{pw}\" /f\r\n"
            "reg add \"%WL%\" /v AutoLogonCount /t REG_DWORD /d 0 /f\r\n"
            "reg unload HKLM\\DFIRAIO_SW\r\n"
            "echo Done. Unmount the disk and boot the VM; it will log in automatically.\r\n", "utf-8")
        job.result.update(vmx=str(vmx), vmdk=str(desc), dir=str(outdir))
        log.write(f"VMware files written in {outdir}:\n  {vmx.name}\n  {desc.name}\n  {bat.name}\n  {alog.name}\n")
        log.write(f"Guest OS: {pl['guestos']}   Firmware: {pl['firmware'].upper()}   Boot controller: {pl['controller'].upper()}\n")
    return run


def _launch(vmx: str):
    vm = tools.resolve("vmware")
    try:
        if vm["installed"] and Path(vm["path"]).name.lower().startswith("vmrun"):
            subprocess.Popen([vm["path"], "-T", "ws", "start", vmx, "gui"], creationflags=NOWIN)
        elif vm["installed"]:
            subprocess.Popen([vm["path"], vmx], creationflags=NOWIN)
        elif IS_WINDOWS:
            os.startfile(vmx)  # noqa: S606 - open with the registered VMware handler
    except Exception:  # noqa: BLE001
        pass


@app.post("/api/vmboot/build")
def vmboot_build():
    c = case()
    b = request.json or {}
    ev = _ev(b["ev"])
    if ev.get("kind") != "image":
        return err("Boot as VM works on disk images.")
    binroot = _tsk_bin()
    if not binroot:
        return err("Install The Sleuth Kit on the Tools page first.")
    size = _image_size(ev, binroot)
    try:
        if shutil.disk_usage(c.root).free < size * 1.05:
            return err(f"Not enough free space for the working disk (needs about {size >> 30} GB on the case drive). "
                       f"Free up space or move the case to a larger drive.")
    except OSError:
        pass
    osname = b.get("guestos_name") or _detect_os(c, ev)
    pl = vmimage.plan(osname, _partition_scheme(ev, binroot), size)
    if b.get("guestos"):
        pl["guestos"] = b["guestos"]
    name = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in f"{ev['id']}_{ev['name']}")[:48] or ev["id"]
    outdir = c.root / "vmboot" / ev["id"]
    outdir.mkdir(parents=True, exist_ok=True)
    flat = outdir / f"{name}-flat.vmdk"
    job = Job(f"Boot as VM: {ev['id']} {ev['name']}", "vmboot", ev["id"], outdir,
              options={"guestos": pl["guestos"], "firmware": pl["firmware"]})
    job.steps.append(_convert_step(ev, binroot, flat, size))
    job.steps.append(_write_vm_files(outdir, name, flat, size, pl, int(b.get("mem") or 4096),
                                     int(b.get("cpus") or 2), bool(b.get("persistent")),
                                     autologon_user=(b.get("autologon_user") or "").strip(),
                                     autologon_pw=(b.get("autologon_pw") or ""),
                                     autologon_domain=(b.get("autologon_domain") or ".").strip()))
    if b.get("launch"):
        job.on_done = lambda j: _launch(j.result.get("vmx", ""))
    jid = runner.submit(job)
    c.log("BOOT AS VM", f"{ev['id']} guestOS={pl['guestos']} firmware={pl['firmware']}")
    return jsonify(job=jid, dir=str(outdir))


@app.post("/api/vmboot/open")
def vmboot_open():
    """Launch VMware on an already-built VM for this evidence."""
    c = case()
    b = request.json or {}
    ev = _ev(b["ev"])
    vmxs = sorted((c.root / "vmboot" / ev["id"]).glob("*.vmx"))
    if not vmxs:
        return err("No VM has been built for this evidence yet.")
    _launch(str(vmxs[0]))
    return jsonify(ok=True, vmx=str(vmxs[0]))
