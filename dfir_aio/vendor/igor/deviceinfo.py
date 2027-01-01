"""Recover a curated, examiner-standard set of device identifiers from an iOS or
Android extraction — aligned to the fields a tool like AXIOM reports, in a fixed
order, one clean value per field (no duplicate/cluttered entries).

Each value carries the source file it came from (forensic provenance).
Works on full-file-system and logical/folder extractions; iOS backups via plists.
"""
from __future__ import annotations
import os
import plistlib
import re
import sqlite3
from pathlib import Path


def _plist(fp):
    try:
        with open(fp, "rb") as f:
            return plistlib.load(f)
    except Exception:  # noqa: BLE001
        return None


def _find(root: Path, name, contains=None, maxhits=6):
    name = name.lower(); contains = (contains or "").lower().replace("\\", "/")
    hits = []
    for dp, _dn, fns in os.walk(root):
        dpl = Path(dp).as_posix().lower()
        for fn in fns:
            if fn.lower() == name and (not contains or contains in (dpl + "/" + fn.lower())):
                hits.append(Path(dp) / fn)
                if len(hits) >= maxhits:
                    return hits
    return hits


def _set(info, field, value, source):
    """Set a field once (first/best source wins) — keeps the panel clean and ordered."""
    if value in (None, "", b"") or field in info:
        return
    v = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    v = v.strip()
    if v and v.lower() not in ("none", "null", "0000000000000000"):
        info[field] = [{"value": v, "source": str(source)}]


# ----------------------------------------------------------------- iOS
# Fixed display order (examiner-standard).
_IOS_ORDER = ["Make", "Device Name", "Model", "OS Version", "Serial Number", "UDID",
              "Phone Number", "IMEI", "ICCID", "IMSI", "Apple ID", "iCloud Display Name",
              "DSID", "iCloud Account Present", "Timezone", "Language", "Locale",
              "Location Services Enabled", "Setup Type"]


_GESTALT_HASH = {           # known MobileGestalt cache hashes (plaintext CacheExtra)
    "0+nc/Udy4WNG8S+Q7a/s1A": "ProductType",
    "h9jDsbgj7bOQeknix+HdWw": "UniqueDeviceID",
    "+3Uf0Pm5F8Xgsh4IOhDxVg": "SerialNumber",
    "Z/dqyWS6OZTRy10UhnPgxg": "PhoneNumber",
}


def _gestalt(root):
    """Read the plaintext CacheExtra of the MobileGestalt cache → {field: value}."""
    out = {}
    for g in _find(root, "com.apple.MobileGestalt.plist", maxhits=3):
        d = _plist(g) or {}
        ce = d.get("CacheExtra")
        if not isinstance(ce, dict):
            continue
        for h, name in _GESTALT_HASH.items():
            v = ce.get(h)
            if isinstance(v, (str, int)) and str(v).strip():
                out.setdefault(name, (str(v).strip(), g))
        # friendly model description, if present
        for v in ce.values():
            if isinstance(v, dict) and v.get("ArtworkDeviceProductDescription"):
                out.setdefault("ModelName", (str(v["ArtworkDeviceProductDescription"]).strip(), g))
                break
    return out


def _first(v):
    """Pull the first scalar out of a nested list/dict (e.g. commcenter 'imeis')."""
    if isinstance(v, dict):
        for key in ("second", "value", "imei", "number"):
            if v.get(key):
                return v[key]
        for x in v.values():
            r = _first(x)
            if r:
                return r
    elif isinstance(v, (list, tuple)):
        for x in v:
            r = _first(x)
            if r:
                return r
    elif isinstance(v, (str, int)) and str(v).strip():
        return v
    return None


def ios(root: Path, info):
    _set(info, "Make", "Apple", "Apple")
    # Lockdown data_ark.plist — device name / OS / timezone / locale / setup
    for ark in _find(root, "data_ark.plist", "lockdown") + _find(root, "data_ark.plist"):
        d = _plist(ark) or {}
        _set(info, "Device Name", d.get("-DeviceName") or d.get("DeviceName"), ark)
        _set(info, "Model", d.get("-ProductType") or d.get("ProductType"), ark)
        _set(info, "OS Version", d.get("-DarkProductVersion") or d.get("-ProductVersion") or d.get("ProductVersion"), ark)
        _set(info, "Serial Number", d.get("-SerialNumber") or d.get("SerialNumber"), ark)
        _set(info, "UDID", d.get("-UniqueDeviceID") or d.get("UniqueDeviceID"), ark)
        _set(info, "Timezone", d.get("-TimeZone"), ark)
        _set(info, "Language", d.get("com.apple.international-Language"), ark)
        _set(info, "Locale", d.get("com.apple.international-Locale"), ark)
        _set(info, "Setup Type", d.get("com.apple.purplebuddy-SetupState"), ark)
    # MobileGestalt cache — authoritative Model/Serial/UDID when data_ark lacks them
    g = _gestalt(root)
    if "ProductType" in g:
        name = g.get("ModelName")
        model = g["ProductType"][0] + (f" ({name[0]})" if name else "")
        _set(info, "Model", model, g["ProductType"][1])
    if "SerialNumber" in g:
        _set(info, "Serial Number", g["SerialNumber"][0], g["SerialNumber"][1])
    if "UniqueDeviceID" in g:
        _set(info, "UDID", g["UniqueDeviceID"][0], g["UniqueDeviceID"][1])
    # CommCenter — ICCID / IMSI / IMEI (nested list) / phone number
    for cc in (_find(root, "com.apple.commcenter.device_specific_nobackup.plist")
               + _find(root, "com.apple.commcenter.plist")):
        d = _plist(cc) or {}
        _set(info, "ICCID", d.get("LastKnownICCID"), cc)
        _set(info, "IMSI", _first(d.get("imsis")) or d.get("LastKnownIMSI") or d.get("lastKnownIMSI"), cc)
        _set(info, "IMEI", _first(d.get("imeis")) or d.get("IMEI") or d.get("imei"), cc)
        for k in ("PhoneNumber", "lastKnownMyPhoneNumber", "CDMAPhoneNumber"):
            _set(info, "Phone Number", d.get(k), cc)
    # Apple ID — MobileMeAccounts.plist (older) then Accounts3.sqlite iCloud account
    for mm in _find(root, "MobileMeAccounts.plist"):
        d = _plist(mm) or {}
        for acc in d.get("Accounts", []) or []:
            _set(info, "Apple ID", acc.get("AccountID"), mm)
            _set(info, "iCloud Display Name", acc.get("DisplayName"), mm)
            _set(info, "DSID", acc.get("AccountDSID") or acc.get("PersonID"), mm)
            _set(info, "iCloud Account Present", "Yes", mm)
    for a3 in _find(root, "Accounts3.sqlite", maxhits=3):
        try:
            c = sqlite3.connect(f"file:{a3.as_posix()}?mode=ro&immutable=1", uri=True)
            row = c.execute("SELECT ZUSERNAME FROM ZACCOUNT WHERE ZACCOUNTDESCRIPTION='iCloud' "
                            "AND ZUSERNAME LIKE '%@%' LIMIT 1").fetchone()
            if not row:
                row = c.execute("SELECT ZUSERNAME FROM ZACCOUNT WHERE ZUSERNAME LIKE '%@%' LIMIT 1").fetchone()
            if row and row[0]:
                _set(info, "Apple ID", row[0], a3)
                _set(info, "iCloud Account Present", "Yes", a3)
            c.close()
        except sqlite3.Error:
            pass
    # iCloud display name / sign-in state
    for ic in _find(root, "com.apple.appleaccount.informationcache.plist") + _find(root, "com.apple.appleaccount.plist"):
        d = _plist(ic) or {}
        _set(info, "iCloud Display Name", d.get("AAAccountFullName"), ic)
        if d.get("AAIsAccountSignedIn") is not None:
            _set(info, "iCloud Account Present", "Yes" if d.get("AAIsAccountSignedIn") else "No", ic)
    # Location Services
    for ld in _find(root, "com.apple.locationd.plist"):
        d = _plist(ld) or {}
        v = d.get("LocationServicesEnabled")
        if v is None:
            v = d.get("LocationServicesEnabledIn8.0")
        if v is not None:
            _set(info, "Location Services Enabled", "True" if v else "False", ld)
    # Setup type fallback
    for pb in _find(root, "com.apple.purplebuddy.plist"):
        d = _plist(pb) or {}
        _set(info, "Setup Type", d.get("SetupState"), pb)
    # Language/Locale fallback from GlobalPreferences
    for gp in _find(root, ".GlobalPreferences.plist", "mobile"):
        d = _plist(gp) or {}
        langs = d.get("AppleLanguages")
        if isinstance(langs, (list, tuple)) and langs:
            _set(info, "Language", langs[0], gp)
        _set(info, "Locale", d.get("AppleLocale"), gp)


# ----------------------------------------------------------------- Android
_AND_ORDER = ["Manufacturer", "Model", "Product Name", "Device", "Chip Name", "OS Version",
              "Build Fingerprint", "Security Patch", "Device ID", "IMSI", "ICCID",
              "Phone Number", "Carrier", "Mobile Country Code", "Mobile Network Code",
              "Bluetooth Address", "Bluetooth Name", "Google Account", "Timezone",
              "Location Services Enabled", "Mock Locations Allowed"]


def _merge_buildprops(root):
    """Merge every build.prop, preferring the system image's values (they hold the real model)."""
    props, src = {}, {}
    paths = _find(root, "build.prop", maxhits=12)
    # system/system build.props are the authoritative ones; sort them last so they win
    paths.sort(key=lambda p: ("/system/" in p.as_posix().lower(), "fingerprint" not in Path(p).read_text("utf-8", "replace").lower() if p.exists() else True))
    for bp in paths:
        try:
            txt = Path(bp).read_text("utf-8", "replace")
        except OSError:
            continue
        for line in txt.splitlines():
            line = line.strip()
            if line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip(); v = v.strip()
            if v:
                props[k] = v; src[k] = bp
    return props, src


def android(root: Path, info):
    props, src = _merge_buildprops(root)

    def P(field, *keys):
        for k in keys:
            if props.get(k):
                _set(info, field, props[k], src.get(k, "build.prop"))
                return
    P("Manufacturer", "ro.product.manufacturer", "ro.product.system.manufacturer", "ro.product.vendor.manufacturer", "ro.product.brand")
    P("Model", "ro.product.model", "ro.product.system.model", "ro.product.vendor.model")
    P("Product Name", "ro.product.name", "ro.product.system.name")
    P("Device", "ro.product.device", "ro.product.system.device")
    P("Chip Name", "ro.soc.model", "ro.board.platform", "ro.hardware")
    P("OS Version", "ro.build.version.release")
    P("Build Fingerprint", "ro.build.fingerprint", "ro.system.build.fingerprint", "ro.vendor.build.fingerprint")
    P("Security Patch", "ro.build.version.security_patch")

    # Android ID (Device ID) + location toggles from settings_secure.xml (modern) / settings.db (old)
    for sx in _find(root, "settings_secure.xml", maxhits=4):
        try:
            t = Path(sx).read_text("utf-8", "replace")
        except OSError:
            continue
        for key, field, conv in (("android_id", "Device ID", None),
                                  ("location_mode", "Location Services Enabled", lambda v: "False" if v == "0" else "True"),
                                  ("mock_location", "Mock Locations Allowed", lambda v: "True" if v not in ("0", "", None) else "False")):
            m = re.search(rf'name="{key}"[^>]*value="([^"]*)"', t)
            if m:
                _set(info, field, conv(m.group(1)) if conv else m.group(1), sx)
    for st in _find(root, "settings.db", "settings"):
        for tbl in ("secure", "global", "system"):
            try:
                c = sqlite3.connect(f"file:{st.as_posix()}?mode=ro&immutable=1", uri=True)
                for k, v in c.execute(f"SELECT name,value FROM {tbl}"):
                    if k == "android_id":
                        _set(info, "Device ID", v, st)
                c.close()
            except sqlite3.Error:
                pass

    # SIM / telephony — IMSI, ICCID, phone number, carrier, MCC/MNC
    for tp in _find(root, "telephony.db", maxhits=3):
        try:
            c = sqlite3.connect(f"file:{tp.as_posix()}?mode=ro&immutable=1", uri=True)
            c.row_factory = sqlite3.Row
            cols = [r[1] for r in c.execute("PRAGMA table_info(siminfo)")]
            if cols:
                for r in c.execute("SELECT * FROM siminfo LIMIT 4"):
                    d = dict(r)
                    _set(info, "IMSI", d.get("imsi"), tp)
                    _set(info, "ICCID", d.get("icc_id") or d.get("iccid"), tp)
                    _set(info, "Phone Number", d.get("phone_number_source_ims") or d.get("number") or d.get("line1_number"), tp)
                    _set(info, "Carrier", d.get("display_name") or d.get("carrier_name"), tp)
                    _set(info, "Mobile Country Code", d.get("mcc_string") or d.get("mcc"), tp)
                    _set(info, "Mobile Network Code", d.get("mnc_string") or d.get("mnc"), tp)
                    break
            c.close()
        except sqlite3.Error:
            pass

    # Bluetooth adapter — address + name (first/[Adapter] section of bt_config.conf)
    for bt in _find(root, "bt_config.conf", "bluedroid"):
        try:
            t = Path(bt).read_text("utf-8", "replace")
        except OSError:
            continue
        a = re.search(r"^\s*Address\s*=\s*(.+)$", t, re.M)
        n = re.search(r"^\s*Name\s*=\s*(.+)$", t, re.M)
        if a:
            _set(info, "Bluetooth Address", a.group(1).strip(), bt)
        if n:
            _set(info, "Bluetooth Name", n.group(1).strip(), bt)

    # Google / other accounts
    for adb in (_find(root, "accounts_ce.db", maxhits=3) + _find(root, "accounts_de.db", maxhits=3)
                + _find(root, "accounts.db", "system", maxhits=3)):
        try:
            c = sqlite3.connect(f"file:{adb.as_posix()}?mode=ro&immutable=1", uri=True)
            for name, typ in c.execute("SELECT name, type FROM accounts"):
                if typ and "google" in typ.lower():
                    _set(info, "Google Account", name, adb)
                    break
            c.close()
        except sqlite3.Error:
            pass

    # Timezone
    for tz in _find(root, "persist.sys.timezone", maxhits=2):
        try:
            _set(info, "Timezone", Path(tz).read_text("utf-8", "replace").strip(), tz)
        except OSError:
            pass


def _ordered(info, order):
    out = {k: info[k] for k in order if k in info}
    for k, v in info.items():      # keep any extras after the standard set
        if k not in out:
            out[k] = v
    return out


def collect(root, platform):
    root = Path(root); info = {}
    if platform == "ios":
        ios(root, info)
        return _ordered(info, _IOS_ORDER)
    android(root, info)
    return _ordered(info, _AND_ORDER)
