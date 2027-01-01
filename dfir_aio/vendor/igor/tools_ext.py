"""Locate optional external tools: Phil Harvey's ExifTool (metadata) and VLC (video playback).
Igor uses them when present and degrades gracefully when not."""
from __future__ import annotations
import json, os, shutil, subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
NOWIN = 0x08000000 if os.name == "nt" else 0

def _find(names, subdirs):
    for n in names:
        p = shutil.which(n)
        if p: return p
    roots = [HERE, HERE.parent] + [Path(os.environ.get(v, "")) for v in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA")]
    for r in roots:
        if not r or not str(r): continue
        for sd in subdirs:
            for n in names:
                c = Path(r) / sd / n
                if c.exists(): return str(c)
    return None

def exiftool_path():
    return _find(["exiftool.exe", "exiftool(-k).exe", "exiftool"],
                 ["exiftool", "exiftool/exiftool", "ExifTool"])

def vlc_path():
    return _find(["vlc.exe", "vlc"], ["VideoLAN/VLC", "VideoLAN\\VLC", "vlc"])

def exif(fp):
    et = exiftool_path()
    if not et: return {"_error": "ExifTool not found. Put exiftool.exe in an 'exiftool' folder next to Igor, or install it (https://exiftool.org)."}
    try:
        r = subprocess.run([et, "-j", "-g1", "-api", "largefilesupport=1", str(fp)],
                           capture_output=True, text=True, timeout=60, creationflags=NOWIN)
        data = json.loads(r.stdout or "[]")
        return data[0] if data else {"_error": "no metadata"}
    except Exception as e:  # noqa: BLE001
        return {"_error": str(e)}

def exif_preview(fp, out):
    """Extract an embedded JPEG preview (for HEIC/RAW the browser can't show). Returns path or None."""
    et = exiftool_path()
    if not et: return None
    for tag in ("-PreviewImage", "-JpgFromRaw", "-ThumbnailImage"):
        try:
            r = subprocess.run([et, "-b", tag, str(fp)], capture_output=True, timeout=30, creationflags=NOWIN)
            if r.stdout and r.stdout[:2] == b"\xff\xd8":
                Path(out).write_bytes(r.stdout); return out
        except Exception:  # noqa: BLE001
            pass
    return None

def open_in_vlc(fp):
    v = vlc_path()
    if not v: return {"error": "VLC not found. Install VLC (https://videolan.org) or put vlc.exe in a 'vlc' folder next to Igor."}
    try:
        subprocess.Popen([v, str(fp)], creationflags=NOWIN)
        return {"ok": True}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
