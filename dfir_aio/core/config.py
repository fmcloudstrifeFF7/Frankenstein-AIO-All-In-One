"""Application settings and well-known paths."""
from __future__ import annotations

import json
import os
import sys
import threading
from pathlib import Path

APP_NAME = "Frankenstein AIO"
APP_SHORT = "DFIR-AIO"
APP_VERSION = "1.3.13"
IS_WINDOWS = os.name == "nt"

PKG_DIR = Path(__file__).resolve().parent.parent          # .../dfir_aio (package)
ROOT_DIR = PKG_DIR.parent                                  # install root
MODULES_DIR = PKG_DIR / "modules"
WEB_DIR = PKG_DIR / "web"
ASSETS_DIR = PKG_DIR / "assets"


def data_dir() -> Path:
    if IS_WINDOWS:
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    d = base / APP_SHORT
    d.mkdir(parents=True, exist_ok=True)
    return d


def tools_dir() -> Path:
    d = data_dir() / "tools"
    d.mkdir(parents=True, exist_ok=True)
    return d


def default_cases_root() -> Path:
    return Path.home() / "Documents" / "DFIR-AIO Cases"


def base_python() -> str:
    """The real interpreter used to create tool venvs.

    In the frozen standalone build sys.executable is the app .exe (not a Python), so it cannot
    create venvs. Borrow a real Python: the installed DFIR-AIO app's venv, then the py launcher / PATH.
    """
    exe = getattr(sys, "_base_executable", None) or sys.executable
    if not getattr(sys, "frozen", False):
        return exe
    import shutil as _shutil
    cands = []
    if IS_WINDOWS:
        la = os.environ.get("LOCALAPPDATA", "")
        if la:
            cands.append(os.path.join(la, "Programs", "DFIR-AIO", "venv", "Scripts", "python.exe"))
        cands.append(r"C:\Program Files\DFIR-AIO\venv\Scripts\python.exe")
    for name in (["py", "python", "python3"] if IS_WINDOWS else ["python3", "python"]):
        w = _shutil.which(name)
        if w:
            cands.append(w)
    for c in cands:
        if c and os.path.exists(c) and os.path.basename(c).lower() != "frankenstein aio.exe":
            return c
    return exe


def venv_python(venv: Path) -> Path:
    return venv / ("Scripts/python.exe" if IS_WINDOWS else "bin/python")


def venv_script(venv: Path, name: str) -> Path:
    return venv / (f"Scripts/{name}.exe" if IS_WINDOWS else f"bin/{name}")


_DEFAULTS = {
    "examiner": "",
    "agency": "",
    "timezone": "UTC",
    "cases_root": str(default_cases_root()),
    "recent_cases": [],
    "tool_paths": {},          # tool id -> user-located executable/folder
    "yara_rules": "",
    "sigma_rules": "",
    "ai_device": "auto",       # auto | cpu | cuda
    "whisper_language": "",    # "" = auto-detect
    "search_max_file_mb": 256,
    "ollama_url": "http://127.0.0.1:11434",
    "ollama_model": "gemma3:4b",
    "data_options": {},        # last Process Evidence choices
    "media_options": {},       # last media-analysis choices
}


class Settings:
    def __init__(self) -> None:
        self.path = data_dir() / "settings.json"
        self._lock = threading.Lock()
        self.data = dict(_DEFAULTS)
        if self.path.exists():
            try:
                self.data.update(json.loads(self.path.read_text("utf-8")))
            except Exception:
                pass

    def get(self, key, default=None):
        return self.data.get(key, _DEFAULTS.get(key, default))

    def update(self, values: dict) -> None:
        with self._lock:
            for k, v in values.items():
                if k in _DEFAULTS:
                    self.data[k] = v
            self._save()

    def set_tool_path(self, tool_id: str, path: str | None) -> None:
        with self._lock:
            tp = dict(self.data.get("tool_paths") or {})
            if path:
                tp[tool_id] = path
            else:
                tp.pop(tool_id, None)
            self.data["tool_paths"] = tp
            self._save()

    def add_recent(self, case_path: str) -> None:
        with self._lock:
            rec = [p for p in self.data.get("recent_cases", []) if p != case_path]
            rec.insert(0, case_path)
            self.data["recent_cases"] = rec[:12]
            self._save()

    def _save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2), "utf-8")
        os.replace(tmp, self.path)


settings = Settings()


def journal_mode_for(path) -> str:
    """SQLite journal mode safe for the volume holding `path`.

    WAL needs a shared-memory file and byte-range locks that exFAT/FAT, removable
    and network volumes don't provide reliably (SQLite then raises
    'disk I/O error'), so use a rollback journal there and keep the faster WAL
    only on fixed NTFS volumes."""
    try:
        if not IS_WINDOWS:
            return "WAL"
        import ctypes
        drive = os.path.splitdrive(os.path.abspath(str(path)))[0]
        if not drive:
            return "WAL"
        root = drive + "\\"
        k32 = ctypes.windll.kernel32
        dtype = k32.GetDriveTypeW(ctypes.c_wchar_p(root))   # 2=removable 3=fixed 4=remote
        fsbuf = ctypes.create_unicode_buffer(64)
        k32.GetVolumeInformationW(ctypes.c_wchar_p(root), None, 0, None, None, None, fsbuf, 64)
        fs = (fsbuf.value or "").upper()
        return "WAL" if (dtype == 3 and fs == "NTFS") else "TRUNCATE"
    except Exception:
        return "TRUNCATE"

# Authorship signature (do not remove) - identifies this build in a hex editor.
BUILD_SIGNATURE = "Frank Mazzola 2026 Frankenstein AIO | github.com/fmcloudstrifeFF7 | FRANKENSTEIN-AIO-AUTHOR-SIGNATURE-DO-NOT-REMOVE"
