"""Windows registry artifact parsers (python-registry, read-only): USB devices and installed programs.

Pure functions over opened hives so they can be unit-tested directly. Used by modules/winartifacts_run.py,
which locates and materialises the hives from a disk image's file catalog.
"""
from __future__ import annotations

import datetime as dt
import re
import struct


def _reg():
    from Registry import Registry
    return Registry


def _open(path):
    try:
        return _reg().Registry(str(path))
    except Exception:  # noqa: BLE001
        return None


def _val(key, name, default=None):
    try:
        return key.value(name).value()
    except Exception:  # noqa: BLE001
        return default


def _key(reg, path):
    try:
        return reg.open(path)
    except Exception:  # noqa: BLE001
        return None


def _current_set(reg) -> str:
    sel = _key(reg, "Select")
    try:
        return f"ControlSet{int(_val(sel, 'Current') or 1):03d}"
    except Exception:  # noqa: BLE001
        return "ControlSet001"


def _ts(key):
    try:
        return key.timestamp().strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:  # noqa: BLE001
        return ""


def _filetime(v):
    """Windows FILETIME (100ns since 1601) int or 8 bytes -> ISO string."""
    try:
        if isinstance(v, (bytes, bytearray)):
            if len(v) < 8:
                return ""
            v = struct.unpack("<Q", bytes(v[:8]))[0]
        if not v:
            return ""
        return (dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=int(v) // 10)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:  # noqa: BLE001
        return ""


# device Property GUIDs for install / first / last connected (Windows 7+)
_PROP = {
    "install": ("{83da6326-97a6-4088-9453-a1923f573b29}", "0064"),
    "first": ("{83da6326-97a6-4088-9453-a1923f573b29}", "0066"),
    "last": ("{83da6326-97a6-4088-9453-a1923f573b29}", "0067"),
    "last_removal": ("{83da6326-97a6-4088-9453-a1923f573b29}", "0068"),
}


def _device_times(dev_key) -> dict:
    out = {}
    props = None
    for s in dev_key.subkeys():
        if s.name().lower() == "properties":
            props = s
            break
    if not props:
        return out
    for label, (guid, pid) in _PROP.items():
        g = next((s for s in props.subkeys() if s.name().lower() == guid.lower()), None)
        if not g:
            continue
        p = next((s for s in g.subkeys() if s.name() == pid), None)
        if not p:
            continue
        v = _val(p, "")                      # the (default) value holds the FILETIME
        if v is None:
            for vv in p.values():
                v = vv.value()
                break
        t = _filetime(v)
        if t:
            out[label] = t
    return out


def parse_usb(system_reg, software_reg=None, ntuser_regs=None) -> list[dict]:
    """USB mass-storage (and MTP) devices: friendly name, serial, VID/PID, first/last connected, user."""
    rows = []
    if not system_reg:
        return rows
    cs = _current_set(system_reg)
    usbstor = _key(system_reg, f"{cs}\\Enum\\USBSTOR")
    # map serial -> drive letters / volume GUIDs from MountedDevices (SYSTEM) for correlation
    seen = set()
    if usbstor:
        for dev in usbstor.subkeys():                 # Disk&Ven_X&Prod_Y&Rev_Z
            m = re.match(r"(?:Disk|CdRom|Other)?&?Ven_(.*?)&Prod_(.*?)(?:&Rev_(.*?))?$", dev.name())
            vendor = (m.group(1) if m else "").strip("_ ")
            product = (m.group(2) if m else "").strip("_ ")
            rev = (m.group(3) if m and m.group(3) else "")
            for inst in dev.subkeys():                 # the serial / instance id
                serial = inst.name()
                disk_serial = serial.split("&")[0] if "&" in serial else serial
                times = _device_times(inst)
                friendly = _val(inst, "FriendlyName") or f"{vendor} {product}".strip()
                rows.append({
                    "Friendly name": friendly, "Vendor": vendor, "Product": product, "Revision": rev,
                    "Serial number": disk_serial, "Instance ID": serial,
                    "First connected": times.get("first") or times.get("install", ""),
                    "Last connected": times.get("last", ""), "Last removed": times.get("last_removal", ""),
                    "Install (key written)": _ts(inst), "Source": "SYSTEM\\USBSTOR"})
                seen.add(disk_serial.lower())
    # USB (VID/PID) enum adds hardware ids for the same devices
    usb = _key(system_reg, f"{cs}\\Enum\\USB")
    if usb:
        for vidpid in usb.subkeys():
            mm = re.search(r"VID_([0-9A-Fa-f]{4}).*PID_([0-9A-Fa-f]{4})", vidpid.name())
            if not mm:
                continue
            for inst in vidpid.subkeys():
                serial = inst.name()
                if serial.lower() in seen:
                    for r in rows:
                        if r["Serial number"].lower() == serial.lower() and not r.get("VID"):
                            r["VID"] = mm.group(1).upper()
                            r["PID"] = mm.group(2).upper()
                    continue
                times = _device_times(inst)
                rows.append({
                    "Friendly name": _val(inst, "FriendlyName") or _val(inst, "DeviceDesc") or vidpid.name(),
                    "VID": mm.group(1).upper(), "PID": mm.group(2).upper(), "Serial number": serial,
                    "Instance ID": serial, "First connected": times.get("first", ""),
                    "Last connected": times.get("last", ""), "Install (key written)": _ts(inst),
                    "Source": "SYSTEM\\USB"})
    # user that mounted the volume (NTUSER MountPoints2 references the volume GUID; best-effort tie by serial)
    for user, nt in (ntuser_regs or {}).items():
        mp = _key(nt, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2")
        if not mp:
            continue
        for s in mp.subkeys():
            name = s.name()
            for r in rows:
                if r.get("Serial number") and r["Serial number"].lower() in name.lower():
                    r.setdefault("User", user)
    return rows


def parse_installed(software_reg, ntuser_regs=None, amcache_reg=None) -> list[dict]:
    """Installed programs from Uninstall keys (machine + per-user) and Amcache InventoryApplication."""
    rows, seen = [], set()

    def add(name, ver, pub, idate, loc, src, user=""):
        name = (name or "").strip()
        if not name:
            return
        key = (name.lower(), (ver or "").lower())
        if key in seen:
            return
        seen.add(key)
        rows.append({"Program": name, "Version": ver or "", "Publisher": pub or "",
                     "Install date": _fmt_date(idate), "Location": loc or "", "User": user, "Source": src})

    def walk_uninstall(reg, bases, src, user=""):
        for base in bases:
            k = _key(reg, base)
            if not k:
                continue
            for s in k.subkeys():
                if _val(s, "SystemComponent") == 1:
                    continue
                add(_val(s, "DisplayName"), _val(s, "DisplayVersion"), _val(s, "Publisher"),
                    _val(s, "InstallDate"), _val(s, "InstallLocation"), src, user)

    if software_reg:
        walk_uninstall(software_reg, ["Microsoft\\Windows\\CurrentVersion\\Uninstall",
                                      "Microsoft\\WOW6432Node\\Windows\\CurrentVersion\\Uninstall",
                                      "WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"], "SOFTWARE Uninstall")
    for user, nt in (ntuser_regs or {}).items():
        walk_uninstall(nt, ["Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall"], "NTUSER Uninstall", user)
    if amcache_reg:
        for base in ("Root\\InventoryApplication", "InventoryApplication"):
            k = _key(amcache_reg, base)
            if not k:
                continue
            for s in k.subkeys():
                add(_val(s, "Name"), _val(s, "Version"), _val(s, "Publisher"),
                    _val(s, "InstallDate"), _val(s, "RootDirPath"), "Amcache InventoryApplication")
            break
    return rows


def _fmt_date(v):
    if not v:
        return ""
    s = str(v).strip()
    m = re.fullmatch(r"(\d{4})(\d{2})(\d{2})", s)         # Uninstall InstallDate = YYYYMMDD
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    return s


# ------------------------------------------------------------------ convenience for the module
def open_hives(paths: dict):
    """paths: {'system':.., 'software':.., 'amcache':.., 'ntuser':{user:path}}  ->  opened Registry objects."""
    out = {"system": _open(paths.get("system")) if paths.get("system") else None,
           "software": _open(paths.get("software")) if paths.get("software") else None,
           "amcache": _open(paths.get("amcache")) if paths.get("amcache") else None,
           "ntuser": {}}
    for u, p in (paths.get("ntuser") or {}).items():
        r = _open(p)
        if r:
            out["ntuser"][u] = r
    return out
