"""Registry of the third-party tools this workbench drives, how to find, install and launch them.

Each Python tool gets its own virtual environment under %LOCALAPPDATA%\\DFIR-AIO\\tools\\<id>
so their dependency versions never collide. Tools are run as separate processes; no
third-party code is copied into this program.
"""
from __future__ import annotations

import glob
import importlib.util
import os
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .config import IS_WINDOWS, base_python, settings, tools_dir, venv_python, venv_script
from .jobs import Step

LOCAL = os.environ.get("LOCALAPPDATA", "")
PF = os.environ.get("ProgramFiles", r"C:\Program Files")
PF86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")


@dataclass
class Tool:
    id: str
    name: str
    category: str
    license: str
    homepage: str
    description: str
    kind: str                       # git-python | pip | ai | external | builtin | git-data | zip-download | msi
    repo: str = ""
    pip: list = field(default_factory=list)
    entry: str = ""                 # script (git-python) or console-script name (pip)
    exe_names: list = field(default_factory=list)
    guess_paths: list = field(default_factory=list)
    winget: str = ""
    download: str = ""
    url: str = ""                   # direct download for zip / msi installs
    exe_rel: str = ""               # zip-download: executable path inside the tool folder (no .exe)
    notes: str = ""
    launchable: bool = False
    admin: bool = False             # must be started elevated (UAC prompt)


TOOLS: list[Tool] = [
    Tool("ileapp", "iLEAPP", "Mobile parsing", "MIT", "https://github.com/abrignoni/iLEAPP",
         "iOS Logs, Events And Plists Parser: hundreds of iPhone/iPad artifacts from full file system "
         "extractions, backups and disk images.", "git-python",
         repo="https://github.com/abrignoni/iLEAPP.git", entry="ileapp.py", launchable=True),
    Tool("aleapp", "ALEAPP", "Mobile parsing", "MIT", "https://github.com/abrignoni/ALEAPP",
         "Android Logs, Events And Protobuf Parser for Android extractions.", "git-python",
         repo="https://github.com/abrignoni/ALEAPP.git", entry="aleapp.py", launchable=True),
    Tool("igor", "Igor", "Mobile parsing", "MIT (bundled)", "https://github.com/",
         "Third-party app artifact finder & mobile-forensics workbench (built from the SANS DFIR posters). "
         "Reads iOS/Android full-file-system, logical and backup extractions — including 30-40 GB zips, directly — "
         "recovers device identifiers, keychain/keystore credentials, and parses messaging apps into "
         "conversation threads. Bundled with Frankenstein; results import into the case automatically.",
         "builtin"),
    Tool("rleapp", "RLEAPP", "Computer / returns parsing", "MIT", "https://github.com/abrignoni/RLEAPP",
         "Returns Logs Events And Protobuf Parser: parses warrant-return and cloud-export data (Google, Apple, "
         "Meta, Snapchat and more) into a reviewable report.", "git-python",
         repo="https://github.com/abrignoni/RLEAPP.git", entry="rleapp.py", launchable=True),
    Tool("dleapp", "DLEAPP", "Computer / desktop parsing", "MIT", "https://github.com/abrignoni/DLEAPP",
         "Desktop Logs Events And Protobuf Parser: parses artifacts from computer and hard-drive evidence "
         "(Windows, macOS and Linux file systems, disk images and triage collections).", "git-python",
         repo="https://github.com/abrignoni/DLEAPP.git", entry="dleapp.py", launchable=True),
    Tool("gleapp", "GLEAPP", "Media triage", "MIT", "https://github.com/abrignoni/GLEAPP",
         "Image and video triage: hashing, de-duplication, metadata, video key frames, known-hash matching "
         "and a review gallery.", "git-python",
         repo="https://github.com/abrignoni/GLEAPP.git", entry="gleapp.py", launchable=True),
    Tool("spectacular", "SpecTacular", "Mobile parsing", "No license published (run-only, not redistributed)",
         "https://github.com/Proudyoungone/SpecTacular",
         "Parser for Meta smart glasses artifacts (Meta View / Meta AI app data) with HTML/Excel/JSON reports.",
         "git-python", repo="https://github.com/Proudyoungone/SpecTacular.git", entry="SpecTacular.py",
         pip=["Pillow", "pillow-heif"], launchable=True,
         notes="Downloaded straight from the author's repository onto your PC; not bundled."),
    Tool("iwmsan", "IWMSAN", "Mobile parsing", "MIT", "https://github.com/fmcloudstrifeFF7/IWMSAN",
         "\u201cI Wear My Sunglasses At Night\u201d \u2014 Meta AI / Ray-Ban Meta glasses parser (iOS + Android, "
         "old & new app versions). Recovers linked accounts, prompts and Meta AI replies, glasses & case "
         "serials, firmware and SKU, and hashes glasses media; produces an HTML report and a KMZ of media "
         "locations. Bundled with Frankenstein; runs on iOS/Android evidence via the Meta AI module.",
         "builtin"),
    Tool("dfx", "DFX — DVR Forensic Extractor (Beta Testing)", "Video / DVR forensics", "MIT",
         "https://github.com/ThinkTank4n6",
         "DVR Forensic Extractor (ThinkTank4n6): reads DVR / NVR drives and E01 images read-only and carves "
         "video by signature (Dahua DHAV, Hikvision, MP4 / AVI / MKV, ASF). Produces an HTML report, "
         "carve_log.csv and one file per carved clip. PRE-RELEASE — the author says it is not yet tested on "
         "real DVR evidence; validate signatures before casework.",
         "external", exe_names=["DFX-cli", "DFX"],
         guess_paths=[os.path.expanduser(r"~\Downloads\DFX-v2026.11.1.16-windows\DFX-cli.exe"),
                      r"C:\Tools\DFX\DFX-cli.exe", rf"{LOCAL}\Programs\DFX\DFX-cli.exe"],
         launchable=True,
         notes="Beta / pre-release. If it is not auto-found, set its path to DFX-cli.exe on the Tools page."),
    Tool("dyfyk", "DYFYK — iOS keychain decryptor", "Mobile parsing", "MIT",
         "https://github.com/fmcloudstrifeFF7",
         "“Did You Forget Your Keys” — decrypts the iOS keychain backup "
         "(backup_keychain_v2.plist) from a Cellebrite full file system / AFU extraction: recovers services, "
         "accounts, access groups and secret values, including SQLCipher keys for Signal / Session. On a GrayKey "
         "extraction the keychain is already clear, so DFIR-AIO surfaces the keychain plist and passwords list. "
         "Bundled with Frankenstein; runs from the Mobile Artifacts keychain module. Output holds plaintext "
         "secrets — handle as evidence.",
         "builtin"),
    Tool("hexviewer", "Magnet Video Hex Viewer", "Video / DVR forensics", "Freeware",
         "https://www.magnetforensics.com",
         "Magnet’s free hex viewer built for video / DVR work: inspect file structure, headers and frames "
         "in hex with video-aware navigation. Pairs with DFX for DVR carving; launched alongside Frankenstein.",
         "external", exe_names=["magnetvideohexviewer"], launchable=True,
         guess_paths=[os.path.expanduser(r"~\Desktop\HexViewer\magnetvideohexviewer.exe"),
                      r"C:\Tools\HexViewer\magnetvideohexviewer.exe"]),
    Tool("regripper", "RegRipper 3.0", "Computer forensics", "See repo (Harlan Carvey)",
         "https://github.com/keydet89/RegRipper3.0",
         "RegRipper (Harlan Carvey): runs 250+ plugins against Windows registry hives (SYSTEM, SOFTWARE, SAM, "
         "SECURITY, NTUSER.DAT, USRCLASS.DAT, Amcache) and produces the familiar per-hive plugin reports. "
         "Frankenstein runs rip.exe with the matching profile for each hive found in an image; run the Sleuth Kit "
         "file listing first so the hives are catalogued.",
         "external", exe_names=["rip"],
         guess_paths=[os.path.expanduser(r"~\Desktop\RegRipper\rip.exe"),
                      r"C:\Tools\RegRipper\rip.exe", rf"{LOCAL}\Programs\RegRipper\rip.exe"],
         notes="Point this at rip.exe in your RegRipper 3.0 folder if it is not auto-found."),
    Tool("hindsight", "Hindsight", "Computer forensics", "Apache-2.0",
         "https://github.com/obsidianforensics/hindsight",
         "Hindsight (Ryan Benson): internet-history forensics for Chrome / Chromium. Parses history, "
         "downloads, cookies, autofill, Local & Session Storage, preferences and extensions into a "
         "unified timeline. Bundled with Frankenstein; runs on the browser profiles found in an image "
         "(run the Sleuth Kit file listing first so they are catalogued).",
         "builtin"),
    Tool("macapt", "mac_apt (macOS Artifact Parsing Tool)", "Computer forensics", "MIT",
         "https://github.com/ydkhatri/mac_apt",
         "mac_apt (Yogesh Khatri): comprehensive macOS & APFS forensics. Reads E01 / DD / DMG / SPARSE / VMDK "
         "images and mounted volumes natively (handles the Apple container, no mount needed) and runs 60+ plugins "
         "— unified logs, Spotlight, KnowledgeC, Safari, users, networking, installed apps, quarantine and more "
         "— into a SQLite database. Install from the Tools page (clones the repo and builds its venv).",
         "git-python", repo="https://github.com/ydkhatri/mac_apt.git", entry="mac_apt.py"),
    Tool("dissect", "Dissect (Fox-IT)", "Computer forensics", "AGPL-3.0", "https://github.com/fox-it/dissect",
         "Reads disk images (E01, raw, VMDK, VHDX...) and triage collections directly and parses Windows, "
         "Linux and macOS artifacts: event logs, prefetch, registry, browser history and more.", "pip",
         pip=["dissect"], entry="target-query"),
    Tool("iped", "IPED (Indexer and Processor of Digital Evidence)", "Computer forensics", "GPL-3.0",
         "https://github.com/sepinf-inc/IPED",
         "IPED (Brazilian Federal Police): a full open-source forensic processing and analysis suite — indexes "
         "disk images, extractions and folders with carving, OCR, hashing, keyword search and image/video "
         "categorization, reviewed in its own rich analysis GUI. Self-contained: bundles its own Java and Python. "
         "Workflow — it is NOT a double-click app: process evidence from the command line with "
         "'iped.exe -d <evidence> -o <case folder>', then IPED's analysis GUI opens automatically; reopen an "
         "existing case later with 'iped.exe -r <case>'. The core needs no extra install; optional AI features "
         "(face/age/NSFW detection, audio transcription) add packages to its bundled Python or the separate plugin "
         "pack. Download an IPED release and point this at iped.exe.",
         "external", exe_names=["iped", "IPED"],
         guess_paths=[os.path.expanduser(r"~\Desktop\IPED\iped.exe"), r"C:\IPED\iped.exe",
                      os.path.expanduser(r"~\Downloads\IPED\iped.exe")]),
    Tool("volatility3", "Volatility 3", "Memory forensics", "Volatility Software License 1.0",
         "https://github.com/volatilityfoundation/volatility3",
         "Memory image analysis: processes, command lines, network connections, injected code.", "pip",
         pip=["volatility3", "pefile", "yara-python"], entry="vol",
         notes="Downloads Windows symbol files from Microsoft on first use of each memory image's OS build."),
    Tool("pymobiledevice3", "pymobiledevice3", "Acquisition", "GPL-3.0-or-later",
         "https://github.com/doronz88/pymobiledevice3",
         "Talks to iPhones/iPads over USB: device info and full backups.", "pip",
         pip=["pymobiledevice3"], entry="pymobiledevice3",
         notes="Windows needs Apple's device drivers: install Apple Devices (Microsoft Store) or iTunes."),
    Tool("adb", "Android platform-tools (adb)", "Acquisition", "Google SDK terms (binaries); source Apache-2.0",
         "https://developer.android.com/tools/releases/platform-tools",
         "Android Debug Bridge: list devices, pull shared storage, bug reports.", "external",
         exe_names=["adb"], winget="Google.PlatformTools",
         guess_paths=[rf"{LOCAL}\Android\Sdk\platform-tools\adb.exe", r"C:\platform-tools\adb.exe",
                      rf"{LOCAL}\Microsoft\WinGet\Links\adb.exe"],
         download="https://developer.android.com/tools/releases/platform-tools",
         notes="Not bundled (Google's license restricts redistribution). Install it yourself, then Locate."),
    Tool("ufade", "UFADE", "Acquisition", "GPL-3.0", "https://github.com/prosch88/UFADE",
         "Universal Forensic Apple Device Extractor: iTunes-style, Logical+ (incl. UFED-style), PRFS and jailbroken "
         "file system backups, unified logs, sysdiagnose, crash reports, developer screenshots.", "zip-download",
         url="https://github.com/prosch88/UFADE/releases/download/v1.0.4/UFADE_1.0.4_win_x64.zip",
         entry="UFADE", exe_rel="UFADE", exe_names=["UFADE"], launchable=True,
         download="https://github.com/prosch88/UFADE/releases",
         notes="Large download (about 1.1 GB, includes Developer Disk Images). Needs Apple Devices (Microsoft Store) "
               "or iTunes for the USB driver."),
    Tool("alex", "ALEX", "Acquisition", "GPL-3.0", "https://github.com/prosch88/ALEX",
         "Android Logical Extractor (UFADE's ADB counterpart): logical, ADB backup, UFED-style and physical (rooted / "
         "Ubuntu Touch) acquisitions for Android, FireOS and WearOS, with device reports.", "zip-download",
         url="https://github.com/prosch88/ALEX/releases/download/v0.6/ALEX_0.6_win_x64.zip",
         entry="ALEX", exe_rel="ALEX", exe_names=["ALEX"], launchable=True,
         download="https://github.com/prosch88/ALEX/releases",
         notes="Early release. Brings its own adb; close other adb sessions before starting it."),
    Tool("ftkimager", "FTK Imager", "Acquisition", "Freeware (Exterro)",
         "https://www.exterro.com/digital-forensics-software/ftk-imager",
         "Physical/logical drive imaging to E01 or raw with hashing and verification.", "external",
         exe_names=["ftkimager"],
         guess_paths=[rf"{PF}\AccessData\FTK Imager\ftkimager.exe", rf"{PF}\Exterro\FTK Imager\ftkimager.exe",
                      r"C:\Tools\ftkimager.exe", r"C:\FTK\ftkimager.exe"],
         download="https://www.exterro.com/digital-forensics-software/ftk-imager",
         notes="Point Locate at your ftkimager.exe. Imaging physical drives needs the app run as administrator."),
    Tool("vmware", "VMware Workstation / Player (vmrun)", "Virtualization", "Proprietary (Broadcom; free Player / paid Workstation)",
         "https://www.vmware.com/products/workstation-player.html",
         "Used by Boot as VM to launch a disk image as a virtual machine. DFIR-AIO builds the VM; VMware runs it.",
         "external", exe_names=["vmrun", "vmware"],
         guess_paths=[rf"{PF}\VMware\VMware Workstationmrun.exe", rf"{PF}\VMware\VMware Playermrun.exe",
                      rf"{PF}(x86)\VMware\VMware Workstationmrun.exe", rf"{PF}\VMware\VMware Workstationmware.exe",
                      rf"{PF}(x86)\VMware\VMware Playermrun.exe"],
         download="https://www.vmware.com/products/workstation-player.html", launchable=False,
         notes="Install VMware Workstation or the free VMware Workstation Player, then Locate vmrun.exe or vmware.exe."),
    Tool("ai", "AI models: CLIP ViT-L/14 + UnivFD + Whisper large-v3-turbo", "AI analysis",
         "CLIP code MIT (weights: OpenAI, no separate license); UnivFD MIT; Whisper MIT; faster-whisper MIT",
         "https://github.com/mlfoundations/open_clip",
         "Semantic image search ('screenshot of a chat', 'handgun'), AI-generated image scoring (UnivFD) "
         "and offline speech-to-text for audio and video.", "ai",
         notes="Large download (~3-5 GB with PyTorch). Uses an NVIDIA GPU automatically if present."),
    Tool("crush", "Crush", "Viewer", "Apache-2.0", "https://github.com/kalink0/crush-forensics",
         "Forensic workbench for browsing archives, images, backups, SQLite, plists, protobuf, hex and more.",
         "external", exe_names=["crush"], winget="kalink0.Crush",
         guess_paths=[rf"{LOCAL}\Microsoft\WinGet\Links\crush.exe", rf"{LOCAL}\Programs\Crush\crush.exe",
                      rf"{PF}\Crush\crush.exe"], launchable=True),
    Tool("sleuthkit", "The Sleuth Kit 4.15", "Computer forensics", "CPL-1.0 / IBM Public License 1.0",
         "https://www.sleuthkit.org/sleuthkit/",
         "The classic file system toolkit: partition tables, every file across all volumes including deleted "
         "entries, MACB timelines and deleted-file recovery from E01/raw images.", "zip-download",
         url="https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-4.15.0/sleuthkit-4.15.0-win32.zip",
         entry="tsk_gettimes", exe_rel="bin/tsk_gettimes", exe_names=["tsk_gettimes"],
         download="https://github.com/sleuthkit/sleuthkit/releases"),
    Tool("chainsaw", "Chainsaw + Sigma rules", "Detection", "Chainsaw GPL-3.0; Sigma rules DRL-1.1",
         "https://github.com/WithSecureLabs/chainsaw",
         "Hunts Windows event logs (.evtx) with Sigma detection rules.", "external",
         exe_names=["chainsaw"], guess_paths=[r"C:\Tools\chainsaw\chainsaw.exe"],
         download="https://github.com/WithSecureLabs/chainsaw/releases",
         notes="Download the Windows release zip, extract it, then Locate chainsaw.exe. "
               "Sigma rules are fetched with 'Install Sigma rules'."),
    Tool("sigma", "SigmaHQ rules", "Detection", "DRL-1.1 (credit rule authors in results)",
         "https://github.com/SigmaHQ/sigma", "Community detection rules used by Chainsaw.", "git-data",
         repo="https://github.com/SigmaHQ/sigma.git"),
    Tool("bitlocker_key_finder", "BitLocker Key Finder v3.3", "Encryption", "Freeware (North Loop Consulting)",
         "https://www.northloopconsulting.com/", "Finds BitLocker recovery key files, .BEK startup keys and 48-digit "
         "recovery passwords in TXT/CSV/DOCX/XLSX/RTF on a folder or mounted volume, and (as administrator) saves the "
         "keys of volumes mounted on this machine. DFIR-AIO starts it with an administrator prompt.", "external",
         exe_names=["Bitlocker_Key_Finder_v3_3", "Bitlocker_Key_Finder"],
         guess_paths=[r"C:\Tools\Bitlocker_Key_Finder_v3_3.exe", rf"{LOCAL}\DFIR-AIO\tools\bitlocker_key_finder\Bitlocker_Key_Finder_v3_3.exe"],
         launchable=True, admin=True,
         notes="Locate your copy of Bitlocker_Key_Finder_v3_3.exe. It reads folders and mounted drives, not image files: "
               "for an E01, mount it (FTK Imager / Arsenal Image Mounter) and point it at the drive letter - or use "
               "DFIR-AIO's built-in 'BitLocker key search', which reads E01s directly."),
    Tool("velociraptor", "Velociraptor", "Endpoint / triage", "AGPL-3.0", "https://github.com/Velocidex/velociraptor",
         "Endpoint collection and hunting. Launched as its own GUI.", "external",
         exe_names=["velociraptor"], guess_paths=[r"C:\Tools\velociraptor.exe"],
         download="https://github.com/Velocidex/velociraptor/releases", launchable=True),
    Tool("hxd", "HxD hex editor", "Viewer", "Freeware (closed source, Maël Hörz)", "https://mh-nexus.de/en/hxd/",
         "Hex editor and disk/RAM viewer. DFIR-AIO opens a read-only copy of the selected file in it (Open in HxD), "
         "so the evidence can't be changed.", "external", exe_names=["HxD", "HxD64"], winget="MHNexus.HxD",
         guess_paths=[rf"{PF}\HxD\HxD.exe", rf"{PF86}\HxD\HxD.exe", rf"{LOCAL}\Programs\HxD\HxD.exe"],
         download="https://mh-nexus.de/en/downloads.php?product=HxD20", launchable=True),
    Tool("vlc", "VLC media player", "Viewer", "GPL-2.0 (VideoLAN)", "https://www.videolan.org/vlc/",
         "Plays practically every video and audio format (3GP, AMR, OPUS, MKV, HEVC, damaged files). DFIR-AIO's "
         "Play in VLC buttons open the file read-only in it.", "external", exe_names=["vlc"], winget="VideoLAN.VLC",
         guess_paths=[rf"{PF}\VideoLAN\VLC\vlc.exe", rf"{PF86}\VideoLAN\VLC\vlc.exe"],
         download="https://www.videolan.org/vlc/", launchable=True),
    Tool("timeglyph", "TimeGlyph 0.9.5 (engine + Lens)", "Timestamps", "Apache-2.0", "https://github.com/SecurityRonin/timeglyph",
         "Forensic timestamp decipherment: decodes a raw value every way a system might have written it (45 formats - "
         "FILETIME, WebKit, Cocoa, iOS ns, HFS+, Snowflake IDs, OLE...) and ranks the readings with citations. Powers the "
         "Timestamp Lens and column decoding; the bundled Lens overlay decodes any number under your pointer in any app.",
         "zip-download", url="https://github.com/SecurityRonin/timeglyph/releases/download/v0.9.5/"
         "timeglyph-0.9.5-x86_64-pc-windows-msvc.zip", entry="timeglyph", exe_rel="timeglyph", exe_names=["timeglyph"],
         winget="", download="https://github.com/SecurityRonin/timeglyph/releases", launchable=True),
    Tool("dcode", "DCode (Digital Detective)", "Timestamps", "Freeware (closed source)",
         "https://www.digital-detective.net/dcode/", "Classic timestamp decoder/encoder for dozens of date formats. "
         "Closed source, so it is launched alongside.", "external", exe_names=["DCode"], winget="DigitalDetective.DCode",
         guess_paths=[rf"{PF86}\Digital Detective\DCode\DCode.exe", rf"{PF}\Digital Detective\DCode\DCode.exe",
                      rf"{PF86}\Digital Detective\DCode v5\DCode.exe", rf"{PF}\Digital Detective\DCode v5\DCode.exe"],
         download="https://www.digital-detective.net/dcode/", launchable=True),
    Tool("yara", "YARA (yara-python)", "Detection", "BSD-3-Clause", "https://github.com/VirusTotal/yara-python",
         "Pattern/signature scanning of evidence files with your YARA rules.", "builtin"),
]

BY_ID = {t.id: t for t in TOOLS}


def tool_home(tid: str) -> Path:
    return tools_dir() / tid


def _long_paths_ok() -> bool:
    if not IS_WINDOWS:
        return True
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem") as k:
            return winreg.QueryValueEx(k, "LongPathsEnabled")[0] == 1
    except OSError:
        return False


def ai_root() -> Path:
    """Folder of the AI environment + models. PyTorch's deep file paths break pip under Windows'
    260-character limit when the user profile path is long, so without long-path support the AI
    environment lives in a short folder at the root of the system drive."""
    home = tool_home("ai")
    if (home / "installed.ok").exists() or _long_paths_ok():
        return home
    for cand in (Path(os.environ.get("SystemDrive", "C:") + "\\") / "DFIR-AI",
                 Path(os.environ.get("LOCALAPPDATA", str(home))) / "DAI"):
        try:
            cand.mkdir(parents=True, exist_ok=True)
            (cand / ".w").write_text("x")
            (cand / ".w").unlink()
            return cand
        except OSError:
            continue
    return home


def ai_models_dir() -> Path:
    return ai_root() / "models"


def _venv(tid: str) -> Path:
    if tid == "ai":
        return ai_root() / "venv"
    return tool_home(tid) / "venv"


def _src(tid: str) -> Path:
    return tool_home(tid) / "src"


def resolve(tid: str) -> dict:
    """Where is the tool, and is it usable?"""
    t = BY_ID[tid]
    user = (settings.get("tool_paths") or {}).get(tid)
    info = {"installed": False, "path": None, "python": None, "located_by": None}
    if t.kind == "git-python":
        src, py = _src(tid), venv_python(_venv(tid))
        if user and Path(user).exists():
            # user pointed at an existing checkout (folder with the entry script)
            up = Path(user)
            script = up / t.entry if up.is_dir() else up
            if script.exists():
                frozen = script.suffix.lower() == ".exe"         # packaged build (e.g. GLEAPP.exe), not a script
                info.update(installed=True, path=str(script),
                            python=None if frozen else (str(py) if py.exists() else base_python()), located_by="user")
                return info
        if (src / t.entry).exists() and py.exists():
            info.update(installed=True, path=str(src / t.entry), python=str(py), located_by="managed")
        elif tid == "gleapp" and gleapp_exe():
            info.update(installed=True, path=gleapp_exe(), python=None, located_by="user" if user else "found")
    elif t.kind == "pip":
        exe = venv_script(_venv(tid), t.entry)
        if exe.exists():
            info.update(installed=True, path=str(exe), python=str(venv_python(_venv(tid))), located_by="managed")
        elif user and Path(user).exists():
            info.update(installed=True, path=user, located_by="user")
    elif t.kind == "ai":
        py = venv_python(_venv(tid))
        marker = ai_root() / "installed.ok"
        if py.exists() and marker.exists():
            info.update(installed=True, path=str(py), python=str(py), located_by="managed")
    elif t.kind == "git-data":
        src = _src(tid)
        if (src / "rules").exists():
            info.update(installed=True, path=str(src), located_by="managed")
        elif user and Path(user).exists():
            info.update(installed=True, path=user, located_by="user")
    elif t.kind == "zip-download":
        rel = t.exe_rel or f"bin/{t.entry}"
        exe = tool_home(tid) / (rel + (".exe" if IS_WINDOWS else ""))
        if user and Path(user).exists():
            up = Path(user)
            cand = up / (rel + (".exe" if IS_WINDOWS else "")) if up.is_dir() else up
            if cand.exists():
                info.update(installed=True, path=str(cand), located_by="user")
                return info
        if exe.exists():
            info.update(installed=True, path=str(exe), located_by="managed")
    elif t.kind == "builtin":
        ok = importlib.util.find_spec("yara") is not None if tid == "yara" else True
        info.update(installed=ok, path=sys.executable if ok else None, python=sys.executable, located_by="builtin")
    else:  # external
        cand = []
        if user:
            cand.append(user)
        for n in t.exe_names:
            w = shutil.which(n)
            if w:
                cand.append(w)
        for g in t.guess_paths:
            if g and "*" in g:
                cand += sorted(glob.glob(g), reverse=True)    # newest version first
            elif g:
                cand.append(g)
        for c in cand:
            if c and Path(c).exists() and Path(c).is_file():
                info.update(installed=True, path=str(c), located_by="user" if c == user else "auto")
                break
    return info


def status_all() -> list[dict]:
    out = []
    for t in TOOLS:
        d = {k: getattr(t, k) for k in ("id", "name", "category", "license", "homepage", "description", "kind",
                                        "winget", "download", "notes", "launchable", "admin")}
        d.update(resolve(t.id))
        d["can_install"] = t.kind in ("git-python", "pip", "ai", "git-data", "zip-download", "msi") or bool(t.winget)
        out.append(d)
    return out


def have_git() -> bool:
    return shutil.which("git") is not None


# ---------------- installation ----------------

def _github_zip_step(repo: str, dest: Path):
    """Fallback when git isn't installed: download the default branch as a zip."""
    def run(job, log):
        owner_repo = repo.removeprefix("https://github.com/").removesuffix(".git")
        last = None
        for branch in ("main", "master"):
            url = f"https://github.com/{owner_repo}/archive/refs/heads/{branch}.zip"
            log.write(f"Downloading {url}\n")
            try:
                tmp = dest.parent / "src.zip"
                urllib.request.urlretrieve(url, tmp)
                break
            except Exception as e:
                last = e
        else:
            raise RuntimeError(f"Download failed: {last}")
        if dest.exists():
            shutil.rmtree(dest)
        with zipfile.ZipFile(tmp) as z:
            top = z.namelist()[0].split("/")[0]
            z.extractall(dest.parent)
        os.replace(dest.parent / top, dest)
        tmp.unlink()
        log.write(f"Extracted to {dest}\n")
    return run


def install_steps(tid: str) -> list:
    t = BY_ID[tid]
    home = tool_home(tid)
    home.mkdir(parents=True, exist_ok=True)
    venv, src = _venv(tid), _src(tid)
    py = str(venv_python(venv))
    steps: list = []

    def make_venv():
        if not venv_python(venv).exists():
            steps.append(Step([base_python(), "-m", "venv", str(venv)], "create virtual environment"))
        steps.append(Step([py, "-m", "pip", "install", "--upgrade", "pip", "wheel", "setuptools"],
                          "upgrade pip", optional=True))

    if t.kind in ("git-python", "git-data"):
        if have_git():
            if (src / ".git").exists():
                steps.append(Step(["git", "-C", str(src), "pull", "--ff-only"], "update source"))
            else:
                if src.exists():
                    shutil.rmtree(src, ignore_errors=True)
                steps.append(Step(["git", "clone", "--depth", "1", t.repo, str(src)], "download source"))
        else:
            steps.append(_github_zip_step(t.repo, src))
        if t.kind == "git-python":
            make_venv()
            steps.append(_requirements_step(py, src))
            if t.pip:
                steps.append(Step([py, "-m", "pip", "install", *t.pip], "extra packages", optional=True))
    elif t.kind == "pip":
        make_venv()
        steps.append(Step([py, "-m", "pip", "install", "--upgrade", *t.pip], f"install {' '.join(t.pip)}"))
    elif t.kind == "ai":
        steps += ai_install_steps()
    elif t.kind == "zip-download":
        steps.append(_zip_install_step(t.url, home))
    elif t.kind == "msi":
        msi = home / Path(t.url).name
        steps.append(_download_step(t.url, msi))
        steps.append(Step(["msiexec", "/i", str(msi), "/passive", "/norestart"], "run the installer (approve the "
                          "administrator prompt)", ok_codes=(0, 3010)))
    elif t.winget:
        steps.append(Step(["winget", "install", "-e", "--id", t.winget, "--accept-source-agreements",
                           "--accept-package-agreements", "--scope", "user"], f"winget install {t.winget}",
                          ok_codes=(0, -1978335189)))   # already installed
    else:
        raise ValueError(f"{t.name} can't be installed automatically. Download it from {t.download} and use Locate.")
    return steps


def _download_step(url: str, dest: Path):
    def run(job, log):
        dest.parent.mkdir(parents=True, exist_ok=True)
        log.write(f"Downloading {url}\n")
        tmp = dest.with_suffix(dest.suffix + ".part")
        cancelled = False
        with urllib.request.urlopen(url) as r, open(tmp, "wb") as f:
            total = int(r.headers.get("Content-Length") or 0)
            done, nxt = 0, 0.1
            while True:
                if getattr(job, "cancelled", False):
                    cancelled = True
                    break
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
                done += len(chunk)
                if total and done / total >= nxt:
                    log.write(f"  {done * 100 // total}%  ({done >> 20} MB)\n")
                    nxt += 0.1
        if cancelled:
            log.write("Download cancelled.\n")
            try:
                tmp.unlink()
            except OSError:
                pass
            raise RuntimeError("download cancelled by user")
        os.replace(tmp, dest)
        log.write(f"Saved {dest}\n")
    return run


def _zip_install_step(url: str, home: Path):
    """Download a release zip and unpack it so the tool's bin folder sits at <home>/bin."""
    def run(job, log):
        z = home / "download.zip"
        _download_step(url, z)(job, log)
        for sub in ("bin", "lib", "licenses"):
            shutil.rmtree(home / sub, ignore_errors=True)
        with zipfile.ZipFile(z) as zf:
            names = zf.namelist()
            top = names[0].split("/")[0] + "/" if names and all(n.startswith(names[0].split("/")[0] + "/") for n in names) else ""
            for n in names:
                rel = n[len(top):] if top else n
                if not rel or n.endswith("/"):
                    continue
                dest = home / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(n) as src, open(dest, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        z.unlink()
        log.write(f"Installed to {home}\n")
    return run


def _requirements_step(py: str, src: Path):
    def run(job, log):
        req = src / "requirements.txt"
        cmds = []
        if req.exists():
            cmds.append([py, "-m", "pip", "install", "-r", "requirements.txt"])
        elif (src / "pyproject.toml").exists():
            cmds.append([py, "-m", "pip", "install", "."])
        from .jobs import runner
        for c in cmds:
            rc = runner._exec(job, Step(c, "install requirements", cwd=str(src)), log)
            if rc != 0:
                raise RuntimeError(f"pip exited with {rc}")
    return run


# ---------------------------------------------------------------- GLEAPP: source checkout and/or packaged GLEAPP.exe
GLEAPP_EXE_GUESSES = [r"C:\Program Files\GLEAPP\GLEAPP.exe", r"C:\Program Files (x86)\GLEAPP\GLEAPP.exe",
                      os.path.expandvars(r"%LOCALAPPDATA%\Programs\GLEAPP\GLEAPP.exe")]


def gleapp_source() -> dict | None:
    """A GLEAPP source tree DFIR-AIO can import (gleapp/web/app.py) and a Python that runs it."""
    user = (settings.get("tool_paths") or {}).get("gleapp")
    cands = []
    if user:
        up = Path(user)
        cands.append((up if up.is_dir() else up.parent, None))
    cands.append((_src("gleapp"), venv_python(_venv("gleapp"))))
    managed_py = venv_python(_venv("gleapp"))
    for src, py in cands:
        if (src / "gleapp" / "web" / "app.py").exists():
            py = py if py and py.exists() else (managed_py if managed_py.exists() else Path(base_python()))
            return {"src": str(src), "python": str(py), "entry": str(src / "gleapp.py")}
    return None


def gleapp_exe() -> str | None:
    """The packaged GLEAPP.exe (installer or portable build from GLEAPP's releases), if there is one."""
    user = (settings.get("tool_paths") or {}).get("gleapp")
    cands = []
    if user:
        up = Path(user)
        cands += [up] if up.is_file() else [up / "GLEAPP.exe", up / "gleapp.exe"]
    cands += [Path(g) for g in GLEAPP_EXE_GUESSES if g]
    for c in cands:
        if c.is_file() and c.suffix.lower() == ".exe":
            return str(c)
    return None


def launch(tid: str, args: list[str] | None = None, cwd: str | None = None) -> None:
    info = resolve(tid)
    if not info["installed"]:
        raise RuntimeError(f"{BY_ID[tid].name} is not installed or located yet (see Tools).")
    t = BY_ID[tid]
    if t.kind == "git-python" and not info.get("python"):
        argv = [info["path"], *(args or [])]
    elif t.kind == "git-python":
        argv = [info["python"], info["path"], *(args or [])]
        cwd = cwd or str(Path(info["path"]).parent)
    else:
        argv = [info["path"], *(args or [])]
    if t.admin and IS_WINDOWS:
        import ctypes
        import subprocess as _s
        params = _s.list2cmdline(argv[1:])
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", argv[0], params or None, cwd or str(Path(argv[0]).parent), 1)
        if rc <= 32:
            raise RuntimeError("Windows did not start it as administrator (the UAC prompt was declined or failed).")
        return
    kw = {}
    if IS_WINDOWS:
        kw["creationflags"] = 0x00000008 | 0x00000200   # DETACHED_PROCESS | NEW_PROCESS_GROUP
    subprocess.Popen(argv, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, close_fds=True, **kw)


# ------------------------------------------------------------------------------------- AI models
AI_PACKAGES = ["torch", "torchvision", "open_clip_torch", "faster-whisper", "numpy", "pillow", "pillow-heif",
               "opencv-python-headless", "py7zr", "safetensors", "pypdfium2", "pyclipper", "shapely", "six", "pyyaml",
               "onnxruntime"]
OCR_PACKAGE = "rapidocr_onnxruntime==1.4.4"      # installed --no-deps (it would pull the non-headless OpenCV)
PIP_NET = ["--prefer-binary", "--timeout", "120", "--retries", "10", "--no-warn-script-location"]


def _vc_redist_ok() -> bool:
    if not IS_WINDOWS:
        return True
    sysdir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    return all((sysdir / d).exists() for d in ("vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll"))


def _have_nvidia() -> bool:
    return bool(shutil.which("nvidia-smi")) or (IS_WINDOWS and Path(os.environ.get("SystemRoot", r"C:\Windows"),
                                                                    "System32", "nvidia-smi.exe").exists())


def _run_logged(argv: list, log, timeout=None) -> int:
    """Run a command from inside a callable step, streaming its output into the job log."""
    log.write("\n$ " + " ".join(f'"{a}"' if " " in str(a) else str(a) for a in argv) + "\n")
    log.flush()
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1", PYTHONUNBUFFERED="1")
    kw = {"creationflags": 0x08000000} if IS_WINDOWS else {}
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                         env=env, text=True, encoding="utf-8", errors="replace", **kw)
    for line in p.stdout:
        log.write(line)
        log.flush()
    return p.wait(timeout=timeout)


def _rmtree_long(path: Path) -> None:
    """Delete a folder even when it holds paths longer than 260 characters (Windows)."""
    target = str(path.resolve())
    if IS_WINDOWS and not target.startswith("\\\\?\\"):
        target = "\\\\?\\" + target

    def onerr(func, p, exc):
        try:
            os.chmod(p, 0o777)
            func(p)
        except OSError:
            pass
    shutil.rmtree(target, onerror=onerr)


IMPORT_TEST = ("import torch, torchvision; import torch._subclasses.fake_tensor; "
               "print('PyTorch', torch.__version__, 'imports OK; CUDA', torch.cuda.is_available())")


def _ai_env_steps(venv: Path, clean: bool = False) -> list:
    """Make sure the AI environment exists and is not half-upgraded. A PyTorch that fails to import
    (mixed files from two builds after an interrupted or blocked upgrade) can't be fixed by pip,
    which only sees 'already installed' - so the whole environment is rebuilt."""
    py = venv_python(venv)

    def ensure(job, log):
        _stop_ai_processes(log)
        old = tool_home("ai") / "venv"
        if old.exists() and old.resolve() != venv.resolve():
            log.write(f"Removing the unfinished AI environment at {old} (moving to the shorter folder {venv.parent})\n")
            _rmtree_long(old)
        if py.exists() and not clean:
            rc = _run_logged([str(py), "-c", "import importlib.util,sys; "
                              "sys.exit(0 if importlib.util.find_spec('torch') is None else 1)"], log)
            if rc == 1:      # torch is installed: it must import cleanly
                if _run_logged([str(py), "-c", IMPORT_TEST], log) != 0:
                    log.write("\nThe installed PyTorch is damaged (files from two different builds). "
                              "Rebuilding the AI environment from scratch...\n")
                    clean_now = True
                else:
                    clean_now = False
            else:
                clean_now = False
        else:
            clean_now = py.exists()
        if clean_now and venv.exists():
            _rmtree_long(venv)
            if venv.exists():
                raise RuntimeError(f"Couldn't delete {venv}. Close DFIR-AIO's AI search / any Python windows, "
                                   "or restart Windows, then install again.")
            log.write("Old AI environment removed.\n")
        if not py.exists():
            if _run_logged([base_python(), "-m", "venv", str(venv)], log) != 0:
                raise RuntimeError("Couldn't create the AI environment.")
        _run_logged([str(py), "-m", "pip", "install", "--upgrade", "pip", "wheel", "setuptools", *PIP_NET], log)
    steps = [ensure]
    if IS_WINDOWS and not _vc_redist_ok():
        steps.append(Step(["winget", "install", "-e", "--id", "Microsoft.VCRedist.2015+.x64", "--silent",
                           "--accept-source-agreements", "--accept-package-agreements"],
                          "Microsoft Visual C++ runtime (PyTorch needs it; approve the administrator prompt)",
                          optional=True, ok_codes=(0, -1978335189, 3010)))
    return steps


def _torch_step(venv: Path):
    """Install exactly one PyTorch build: CUDA when an NVIDIA GPU is present (CPU if that fails),
    otherwise CPU. Then prove it imports."""
    py = str(venv_python(venv))

    def run(job, log):
        base = [py, "-m", "pip", "install", "--no-cache-dir", *PIP_NET]
        ok = False
        if _have_nvidia():
            log.write("NVIDIA GPU found: installing the CUDA build of PyTorch (~2.5 GB).\n")
            ok = _run_logged(base + ["torch", "torchvision", "--index-url", "https://download.pytorch.org/whl/cu128"], log) == 0
            if not ok:
                log.write("CUDA build failed; installing the CPU build instead.\n")
        if not ok:
            if _run_logged(base + ["--force-reinstall", "torch", "torchvision", "--index-url",
                                   "https://download.pytorch.org/whl/cpu"], log) != 0 and \
                    _run_logged(base + ["--force-reinstall", "torch", "torchvision"], log) != 0:
                raise RuntimeError("PyTorch could not be installed (see above). If downloads are blocked on this "
                                   "network, use Tools → AI models → Offline install.")
        if _run_logged([py, "-c", IMPORT_TEST], log) != 0:
            raise RuntimeError("PyTorch installed but won't load. Install the Microsoft Visual C++ Redistributable "
                               "(x64) from https://aka.ms/vs/17/release/vc_redist.x64.exe, then press Repair.")
    return run


def _stop_ai_processes(log=None):
    """The app's CLIP search helper keeps PyTorch DLLs open; Windows can't replace open files."""
    try:
        server = sys.modules.get("dfir_aio.server")
        srv = getattr(server, "clip", None) if server else None
        if srv and srv.proc and srv.proc.poll() is None:
            srv.proc.kill()
            srv.proc = None
            if log:
                log.write("Stopped the AI search helper so its files can be updated.\n")
    except Exception:
        pass


def ai_install_steps(clean: bool = False) -> list:
    """Online install: PyTorch (CUDA build when an NVIDIA GPU is present), CLIP + Whisper packages,
    model files into ai_root()/models, then a load test."""
    from .config import MODULES_DIR
    root, venv = ai_root(), _venv("ai")
    py = str(venv_python(venv))
    steps = [lambda job, log: log.write(f"AI folder: {root}\n"
                                        + ("" if _long_paths_ok() else "Windows long paths are off, so a short folder is used.\n"))]
    steps += _ai_env_steps(venv, clean)
    steps.append(_torch_step(venv))
    steps.append(Step([py, "-m", "pip", "install", *AI_PACKAGES[2:], *PIP_NET], "CLIP, Whisper, OCR, imaging libraries"))
    steps.append(Step([py, "-m", "pip", "install", "--no-deps", OCR_PACKAGE, *PIP_NET], "OCR engine (RapidOCR)"))
    steps.append(Step([py, str(MODULES_DIR / "ai_models.py"), "download", "--dest", str(root / "models")],
                      "download model weights (~3.3 GB, resumable)"))
    steps.append(Step([py, str(MODULES_DIR / "ai_prefetch.py"), "--test"], "test-load CLIP and Whisper",
                      env={"DFIR_AI_MODELS": str(root / "models")}))
    steps.append(lambda job, log: (root / "installed.ok").write_text("ok"))
    return steps


def ai_test_steps() -> list:
    from .config import MODULES_DIR
    root = ai_root()
    py = venv_python(_venv("ai"))
    if not py.exists():
        raise ValueError("The AI environment isn't installed yet.")
    return [Step([str(py), str(MODULES_DIR / "ai_prefetch.py"), "--test"], "test AI setup",
                 env={"DFIR_AI_MODELS": str(root / "models")})]


def ai_pack_create_steps(dest: str, gpu: bool) -> list:
    """Build an offline AI pack folder on a PC with internet: Windows wheels for Python 3.12 + model files.
    Copy the folder to the offline PC and use 'Install from offline pack'."""
    from .config import MODULES_DIR
    d = Path(dest) / "DFIR-AIO-AI-Pack"
    plat = ["--only-binary=:all:", "--platform", "win_amd64", "--python-version", "3.12", "--implementation", "cp"]
    py = base_python()
    steps = [lambda job, log: d.mkdir(parents=True, exist_ok=True)]
    if gpu:
        steps.append(Step([py, "-m", "pip", "download", "-d", str(d / "wheels"), *plat, "torch", "torchvision",
                           "--index-url", "https://download.pytorch.org/whl/cu128", *PIP_NET],
                          "PyTorch CUDA wheels (~2.5 GB)"))
    else:
        steps.append(Step([py, "-m", "pip", "download", "-d", str(d / "wheels"), *plat, "torch", "torchvision", *PIP_NET],
                          "PyTorch CPU wheels"))
    steps.append(Step([py, "-m", "pip", "download", "-d", str(d / "wheels"), "--find-links", str(d / "wheels"), *plat,
                       *AI_PACKAGES, "pip", "wheel", "setuptools", *PIP_NET],
                      "CLIP, Whisper and library wheels"))
    steps.append(Step([py, "-m", "pip", "download", "-d", str(d / "wheels"), "--no-deps", *plat, OCR_PACKAGE, *PIP_NET],
                      "OCR engine wheel"))
    steps.append(Step([py, str(MODULES_DIR / "ai_models.py"), "download", "--dest", str(d / "models")],
                      "model weights (~3.3 GB)"))
    steps.append(_download_step("https://aka.ms/vs/17/release/vc_redist.x64.exe", d / "vc_redist.x64.exe"))

    def readme(job, log):
        import json as _j
        (d / "pack.json").write_text(_j.dumps({"format": 1, "python": "3.12", "platform": "win_amd64",
                                               "gpu": gpu, "packages": AI_PACKAGES}, indent=2), "utf-8")
        (d / "README.txt").write_text(
            "DFIR-AIO offline AI pack (CLIP ViT-L/14 + Whisper large-v3-turbo)\n\n"
            "Copy this whole folder to the examination PC, then in DFIR-AIO: Tools -> AI models -> "
            "Install from offline pack, and choose this folder.\n", "utf-8")
        log.write(f"\nOffline pack ready: {d}\n")
    steps.append(readme)
    return steps


def ai_pack_install_steps(pack: str) -> list:
    """Install the AI environment from an offline pack (no internet needed). A pack with only a
    models/ folder (no wheels/) installs the packages online and takes the models from the pack."""
    from .config import MODULES_DIR
    p = Path(pack)
    if (p / "DFIR-AIO-AI-Pack").is_dir():
        p = p / "DFIR-AIO-AI-Pack"
    if not (p / "wheels").is_dir() and not (p / "models").is_dir():
        raise ValueError("That folder isn't an AI pack (no wheels or models folder).")
    root, venv = ai_root(), _venv("ai")
    py = str(venv_python(venv))
    if (p / "wheels").is_dir():
        def fresh(job, log):
            _stop_ai_processes(log)
            if venv.exists():
                _rmtree_long(venv)
            if _run_logged([base_python(), "-m", "venv", str(venv)], log) != 0:
                raise RuntimeError("Couldn't create the AI environment.")
        steps = [fresh]
        if IS_WINDOWS and not _vc_redist_ok():
            if (p / "vc_redist.x64.exe").is_file():
                steps.append(Step([str(p / "vc_redist.x64.exe"), "/install", "/passive", "/norestart"],
                                  "Microsoft Visual C++ runtime from the pack (approve the administrator prompt)",
                                  optional=True, ok_codes=(0, 1638, 3010)))
            else:
                steps.append(lambda job, log: log.write(
                    "[warning] The Microsoft Visual C++ runtime (x64) is missing; PyTorch won't load without it. "
                    "Install vc_redist.x64.exe from Microsoft.\n"))
        steps.append(Step([py, "-m", "pip", "install", "--no-index", "--find-links", str(p / "wheels"),
                           "--no-warn-script-location", *AI_PACKAGES], "install packages from the pack (offline)"))
        steps.append(Step([py, "-m", "pip", "install", "--no-index", "--find-links", str(p / "wheels"), "--no-deps",
                           OCR_PACKAGE], "OCR engine from the pack", optional=True))
        steps.append(Step([py, "-c", IMPORT_TEST], "check PyTorch loads"))
    else:
        steps = _ai_env_steps(venv)
        steps.append(_torch_step(venv))
        steps.append(Step([py, "-m", "pip", "install", *AI_PACKAGES[2:], *PIP_NET], "CLIP, Whisper, OCR, imaging libraries"))
        steps.append(Step([py, "-m", "pip", "install", "--no-deps", OCR_PACKAGE, *PIP_NET], "OCR engine (RapidOCR)"))

    def copy_models(job, log):
        src = p / "models"
        if not src.is_dir():
            log.write("Pack has no models folder; models will be downloaded.\n")
            return
        dst = root / "models"
        for f in src.rglob("*"):
            if f.is_file():
                t = dst / f.relative_to(src)
                if t.exists() and t.stat().st_size == f.stat().st_size:
                    continue
                t.parent.mkdir(parents=True, exist_ok=True)
                log.write(f"copy {f.relative_to(src)} ({f.stat().st_size / 1e6:.0f} MB)\n")
                log.flush()
                shutil.copy2(f, t)
    steps.append(copy_models)
    steps.append(Step([py, str(MODULES_DIR / "ai_models.py"), "download", "--dest", str(root / "models")],
                      "check model files (downloads only what's missing)"))
    steps.append(Step([py, str(MODULES_DIR / "ai_prefetch.py"), "--test"], "test-load CLIP and Whisper",
                      env={"DFIR_AI_MODELS": str(root / "models")}))
    steps.append(lambda job, log: (root / "installed.ok").write_text("ok"))
    return steps
