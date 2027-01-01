"""Identify what a piece of evidence is so the right tools can be offered."""
from __future__ import annotations

import os
import tarfile
from . import fuji
import time
import zipfile
from pathlib import Path

TYPES = {
    "ios_ffs":        "iOS full file system extraction",
    "ios_backup":     "iOS backup (iTunes / Finder style)",
    "android_ffs":    "Android extraction",
    "ufdr":           "Cellebrite UFDR report package",
    "disk_image":     "Disk image (E01 / raw / VHD / VMDK / DMG ...)",
    "dvr_e01":        "DVR hard-drive E01 copy (Beta Testing)",
    "logical_image":  "Logical image (AD1 / L01)",
    "memory":         "Memory image",
    "windows_triage": "Windows triage collection (KAPE / folder)",
    "computer_fs":    "Computer file system folder",
    "macos_fs":       "macOS file system (Fuji acquisition / mounted volume)",
    "media":          "Media (photos / video / audio)",
    "evtx":           "Windows event logs",
    "velociraptor":   "Velociraptor collection",
    "archive":        "Archive (zip / tar / 7z)",
    "folder":         "Folder",
    "file":           "Single file",
}

DISK_EXT = {".e01", ".ex01", ".s01", ".aff", ".aff4", ".afm", ".dd", ".img", ".001", ".vhd", ".vhdx",
            ".vmdk", ".qcow2", ".dmg", ".sparseimage", ".bin", ".raw", ".iso"}
LOGICAL_EXT = {".ad1", ".l01", ".lx01"}
MEMORY_EXT = {".mem", ".vmem", ".lime", ".dmp", ".dump", ".memdump", ".core"}
ARCHIVE_EXT = {".zip", ".tar", ".tgz", ".gz", ".7z", ".ufdr", ".bz2", ".xz"}
IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".heic", ".heif", ".dng"}
VIDEO_EXT = {".mp4", ".mov", ".m4v", ".3gp", ".avi", ".mkv", ".webm", ".wmv", ".mpg", ".mpeg", ".ts"}
AUDIO_EXT = {".mp3", ".m4a", ".aac", ".wav", ".amr", ".opus", ".ogg", ".caf", ".flac", ".wma", ".awb"}
MEDIA_EXT = IMAGE_EXT | VIDEO_EXT | AUDIO_EXT

IOS_MARKERS = ("private/var/mobile/", "private/var/containers/", "var/mobile/library/",
               "mobile/library/sms/sms.db", "private/var/root/", "filesystem1/private/var")
ANDROID_MARKERS = ("data/data/", "data/system/packages.xml", "data/misc/", "data/user/0/", "data/user_de/0/",
                   "sdcard/android/", "storage/emulated/0/", "userdata/data/", "data/media/0/")
WINDOWS_MARKERS = ("windows/system32/config/", "windows/system32/winevt/logs/", "/$mft", "ntuser.dat",
                   "programdata/microsoft/windows/start menu")
UNIX_MARKERS = ("etc/passwd", "var/log/", "library/preferences/", "private/etc/")
MACOS_MARKERS = ("system/library/coreservices/systemversion.plist", "private/var/db/dslocal/nodes/default/users/",
                 "library/preferences/systemconfiguration/preferences.plist", "system/library/coreservices/boot.efi",
                 "private/var/db/.applesetupdone", "users/shared/", "system/applications/", "private/var/vm/",
                 "library/keychains/", "/.ds_store", "system/library/launchdaemons/")


def _norm(p: str) -> str:
    p = p.replace("\\", "/").lower()
    return p if p.startswith("/") else "/" + p


def _classify_names(names, total_hint=None) -> dict:
    counts = {"ios": 0, "android": 0, "windows": 0, "unix": 0, "macos": 0, "media": 0, "evtx": 0, "files": 0,
              "manifest_db": False, "report_xml": False}
    for n in names:
        nn = _norm(n)
        counts["files"] += 1
        if any(m in nn for m in IOS_MARKERS):
            counts["ios"] += 1
        if any(m in nn for m in ANDROID_MARKERS):
            counts["android"] += 1
        if any(m in nn for m in MACOS_MARKERS):
            counts["macos"] += 1
        if any(m in nn for m in WINDOWS_MARKERS):
            counts["windows"] += 1
        if any(m in nn for m in UNIX_MARKERS):
            counts["unix"] += 1
        ext = os.path.splitext(nn)[1]
        if ext in MEDIA_EXT:
            counts["media"] += 1
        elif ext == ".evtx":
            counts["evtx"] += 1
        base = nn.rsplit("/", 1)[-1]
        if base == "manifest.db" and nn.count("/") <= 3:
            counts["manifest_db"] = True
        if base == "report.xml" and nn.count("/") <= 2:
            counts["report_xml"] = True
    return counts


def _pick(counts: dict, container: str) -> str:
    if counts["ios"] >= 3 and counts["ios"] >= counts["android"]:
        return "ios_ffs"
    if counts["android"] >= 3:
        return "android_ffs"
    if counts["windows"] >= 2:
        return "windows_triage"
    if counts["macos"] >= 2:
        return "macos_fs"
    if counts["unix"] >= 3:
        return "computer_fs"
    if counts["evtx"] >= 1 and counts["evtx"] >= counts["files"] * 0.5:
        return "evtx"
    if counts["files"] and counts["media"] >= max(1, counts["files"] * 0.5):
        return "media"
    return "folder" if container == "dir" else "archive"


def _walk_names(root: Path, limit=150000, seconds=20.0):
    t0 = time.time()
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        for f in filenames:
            yield (f if rel == "." else os.path.join(rel, f))
            n += 1
            if n >= limit or time.time() - t0 > seconds:
                return


def _ios_backup_root(p: Path) -> Path | None:
    if (p / "Manifest.db").exists() or (p / "Manifest.mbdb").exists():
        return p
    try:
        subs = [c for c in p.iterdir() if c.is_dir()]
    except OSError:
        return None
    for c in subs[:20]:
        if (c / "Manifest.db").exists() or (c / "Manifest.mbdb").exists():
            return c
    return None


def _has_mbr(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            f.seek(510)
            return f.read(2) == b"\x55\xaa"
    except OSError:
        return False


def leapp_input_type(etype: str, kind: str) -> str:
    if etype == "ios_backup":
        return "itunes"
    if kind in ("zip", "ufdr"):
        return "zip"
    if kind == "tar":
        return "tar"
    if kind == "gz":
        return "gz"
    if kind == "image":
        return "raw"
    if kind == "file":
        return "file"
    return "fs"


def detect(path: str) -> dict:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(path)
    out = {"path": str(p), "type": "file", "kind": "file", "size": 0, "details": {}}

    if p.is_dir():
        out["kind"] = "dir"
        broot = _ios_backup_root(p)
        frep = fuji.find_report(p)
        if frep and not broot:
            out["details"]["fuji"] = fuji.parse(frep)
            fimg = fuji.find_image(frep)
            if fimg and fimg.suffix.lower() in (".dmg", ".sparseimage"):
                # the acquired data is inside a compressed APFS/HFS image our readers can't open directly
                out.update(type="macos_fs", kind="image", path=str(fimg))
                out["details"]["fuji_image"] = str(fimg)
                out["details"]["needs_mount"] = True
            elif fimg and fimg.suffix.lower() == ".zip":
                out.update(type="macos_fs", kind="zip", path=str(fimg))
                out["details"]["fuji_image"] = str(fimg)
            else:
                out.update(type="macos_fs", kind="dir")
        elif (p / "collection_context.json").exists() or ((p / "results").is_dir() and (p / "log.json").exists()):
            out.update(type="velociraptor")
        elif broot:
            out.update(type="ios_backup", path=str(broot))
            out["details"]["encrypted"] = _backup_encrypted(broot)
        else:
            counts = _classify_names(_walk_names(p))
            out["type"] = _pick(counts, "dir")
            out["details"]["counts"] = counts
        out["size"] = _dir_size(p)
    else:
        out["size"] = p.stat().st_size
        name = p.name.lower()
        ext = p.suffix.lower()
        frep = fuji.find_report(p)
        if frep:
            out["details"]["fuji"] = fuji.parse(frep)
        if ext == ".txt" and frep and frep.samefile(p):
            fimg = fuji.find_image(frep)
            if fimg:
                return detect(str(fimg))                 # the report points at the image; describe that
            out.update(type="macos_fs", kind="dir")
            out["label"] = TYPES["macos_fs"]
            out["leapp_type"] = "fs"
            return out
        if frep and ext in (".dmg", ".sparseimage"):
            out.update(type="macos_fs", kind="image")
            out["details"]["needs_mount"] = True
            out["label"] = TYPES["macos_fs"]
            out["leapp_type"] = "raw"
            return out
        if frep and ext == ".zip":
            out.update(type="macos_fs", kind="zip")
            out["label"] = TYPES["macos_fs"]
            out["leapp_type"] = "zip"
            return out
        if ext in LOGICAL_EXT:
            out.update(type="logical_image", kind="image")
        elif ext in MEMORY_EXT or name in ("hiberfil.sys", "memory.raw", "physmem.raw"):
            out.update(type="memory", kind="file")
        elif ext == ".raw" and not _has_mbr(p) and ("mem" in name or "ram" in name):
            out.update(type="memory", kind="file")
        elif ext in DISK_EXT:
            out.update(type="disk_image", kind="image")
        elif ext == ".ufdr" or (ext == ".zip" and _zip_is_ufdr(p)):
            out.update(type="ufdr", kind="zip")
        elif zipfile.is_zipfile(p):
            out["kind"] = "zip"
            try:
                with zipfile.ZipFile(p) as z:
                    names = z.namelist()[:300000]
                counts = _classify_names(names)
                if "collection_context.json" in names or any(n.startswith("results/") and n.endswith(".json")
                                                             for n in names[:5000]):
                    out["type"] = "velociraptor"
                elif counts["manifest_db"]:
                    out["type"] = "ios_backup"
                else:
                    # _pick checks iOS/Android before macOS, so an iPhone FFS zip (which also trips the
                    # shared macOS markers like SystemVersion.plist) is still classed as iOS, not macOS.
                    out["type"] = _pick(counts, "archive")
                out["details"]["counts"] = counts
            except zipfile.BadZipFile:
                out["type"] = "archive"
        elif ext in (".tar", ".tgz", ".gz", ".bz2", ".xz") and _is_tar(p):
            out["kind"] = "tar" if ext == ".tar" else ("gz" if ext in (".tgz", ".gz") else "tar")
            counts = _classify_names(_tar_names(p))
            out["type"] = _pick(counts, "archive")
            out["details"]["counts"] = counts
        elif ext == ".7z":
            out.update(type="archive", kind="7z")
        elif ext == ".evtx":
            out["type"] = "evtx"
        elif ext in MEDIA_EXT:
            out["type"] = "media"
    out["label"] = TYPES.get(out["type"], out["type"])
    out["leapp_type"] = leapp_input_type(out["type"], out["kind"])
    return out


def _zip_is_ufdr(p: Path) -> bool:
    try:
        with zipfile.ZipFile(p) as z:
            return any(n.lower() in ("report.xml", "summary.xml") for n in z.namelist()[:2000])
    except Exception:
        return False


def _is_tar(p: Path) -> bool:
    try:
        return tarfile.is_tarfile(p)
    except Exception:
        return False


def _tar_names(p: Path, limit=40000, seconds=20.0):
    t0 = time.time()
    try:
        with tarfile.open(p, "r:*") as t:
            for i, m in enumerate(t):
                if m.isfile():
                    yield m.name
                if i >= limit or time.time() - t0 > seconds:
                    break
    except Exception:
        return


def _dir_size(p: Path, seconds=10.0) -> int:
    t0 = time.time()
    total = 0
    for dirpath, _, filenames in os.walk(p):
        for f in filenames:
            try:
                total += os.path.getsize(os.path.join(dirpath, f))
            except OSError:
                pass
        if time.time() - t0 > seconds:
            break
    return total


def _backup_encrypted(root: Path) -> bool:
    mp = root / "Manifest.plist"
    if not mp.exists():
        return False
    try:
        import plistlib
        with open(mp, "rb") as f:
            return bool(plistlib.load(f).get("IsEncrypted"))
    except Exception:
        return False
