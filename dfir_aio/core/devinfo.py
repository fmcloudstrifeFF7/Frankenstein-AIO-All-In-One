"""Identified Device: every identifier DFIR-AIO can find for each data source, gathered from

* iLEAPP / ALEAPP's own device-info collection (_HTML/_Script_Logs/DeviceInfo.html of each run),
* the evidence itself: iTunes/Finder backup Info.plist, iOS SystemVersion.plist and Accounts3.sqlite,
  Android build.prop, accounts and SIM databases and bt_config.conf, and Windows registry hives
  (SYSTEM, SOFTWARE, SAM, NTUSER.DAT) found in the file catalog,
* identifier-like rows of the case's parsed artifacts (key/value device and account tables).

Each value keeps where it came from. Results are cached in <case>/device_ids.json until new jobs finish.
"""
from __future__ import annotations

import datetime as dt
import html as _html
import json
import plistlib
import re
import sqlite3
from pathlib import Path

from . import catalog, fsview

GROUPS = ["Device", "Cellular", "Accounts", "Network", "Connected wearables", "Other identifiers"]
CANON = [  # (label, group, regex on the source key) - first match wins
    ("IMEI", "Cellular", r"\bimeis?\b"),
    ("MEID", "Cellular", r"\bmeid\b"),
    ("ICCID", "Cellular", r"icc[_ ]?id|iccid|icci\b"),
    ("IMSI", "Cellular", r"\bimsi\b|subscriber[_ ]?id"),
    ("Phone number", "Cellular", r"phone ?number|msisdn|reported phone|^number$|line ?1 number"),
    ("Carrier", "Cellular", r"carrier|operator name"),
    ("Apple ID / iCloud account", "Accounts", r"apple ?id|icloud|appleid|dsid"),
    ("Google account", "Accounts", r"google account|gmail"),
    ("Microsoft account", "Accounts", r"microsoft account|internetusername|live id|msa\b|outlook account"),
    ("Windows user account", "Accounts", r"windows user|local user|sam user"),
    ("Computer name", "Network", r"computer ?name|host ?name|localhostname|nv hostname"),
    ("Domain", "Network", r"\bdomain\b"),
    ("Last IP address", "Network", r"ip ?address|dhcpipaddress|last ip"),
    ("Wi-Fi MAC address", "Network", r"wi-?fi (mac )?address|wlan mac|wifi mac"),
    ("Bluetooth MAC address", "Network", r"bluetooth (mac )?address"),
    ("Ethernet MAC address", "Network", r"ethernet mac"),
    ("Device name", "Device", r"device ?name|bluetooth name|device/computer name"),
    ("Make / manufacturer", "Device", r"manufacturer|^make$|\bbrand\b|system manufacturer"),
    ("Model", "Device", r"^model$|product ?type|model ?number|system product ?name|device model|^product name$|marketing name"),
    ("Software version", "Device", r"(ios|os|android|software|system|product|display) ?version|^version$|release$|productversion"),
    ("Build", "Device", r"build|fingerprint|ubr$"),
    ("Security patch", "Device", r"security[_ ]?patch"),
    ("Serial number", "Device", r"serial"),
    ("Unique device ID (UDID)", "Device", r"udid|unique identifier|target identifier|unique device id"),
    ("Android ID", "Device", r"android[_ ]?id"),
    ("Advertising ID", "Device", r"advertising identifier|advertising id"),
    ("Time zone", "Device", r"time ?zone"),
    ("Registered owner", "Device", r"registered ?owner|registeredowner|registered organi"),
    ("Install date", "Device", r"install ?date"),
    ("Last backup", "Device", r"last (itunes |cloud )?backup date"),
]
_CANON = [(l, g, re.compile(r, re.I)) for l, g, r in CANON]
NOISE = re.compile(r"(enabled|discoverable|syncing|setupstate|downloadandkeep|calibration|vehicle|wipe|last connected|"
                   r"last disconnected|irk|mode$|^type$)", re.I)


def canon(key: str):
    k = (key or "").strip()
    if NOISE.search(k):
        return None, None
    for label, group, rx in _CANON:
        if rx.search(k):
            return label, group
    return None, None


TOOL_FAMILY = {"ileapp": "iLEAPP", "aleapp": "ALEAPP", "dleapp": "DLEAPP", "rleapp": "RLEAPP", "spectacular": "SpecTacular",
               "dissect": "Dissect", "velociraptor": "Velociraptor", "volatility3": "Volatility", "gleapp": "GLEAPP",
               "vestigex": "VESTIGEX", "metaai": "Meta AI parser (DFIR-AIO)", "tsk": "The Sleuth Kit"}


def family(tool: str) -> str:
    """Which tool a value came from, for the per-tool view of Identified Device."""
    t = (tool or "").strip()
    low = t.lower()
    if low.startswith("ileapp"):
        return "iLEAPP"
    if low.startswith("aleapp"):
        return "ALEAPP"
    if low.startswith("meta ai parser"):
        return "Meta AI parser (DFIR-AIO)"
    if low.startswith("registry") or low == "user profile folder":
        return "Windows registry (DFIR-AIO)"
    for k, v in TOOL_FAMILY.items():
        if low == k or low.startswith(k + " ") or low.startswith(v.lower()):
            return v
    if "exif" in low:
        return "Photo EXIF (DFIR-AIO)"
    return "File readers (DFIR-AIO: plists, databases, build.prop)"


EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class Collector:
    def __init__(self):
        self.items: dict = {}

    def add(self, label, group, value, source, tool="", raw_key=""):
        if value is None:
            return
        v = str(value).strip()
        if not v or v.lower() in ("none", "null", "unknown", "n/a", "0", "(null)", "[]", "{}") or len(v) > 300:
            return
        key = (label, v.lower())
        it = self.items.setdefault(key, {"label": label, "group": group, "value": v, "sources": []})
        src = {"source": str(source)[:300], "tool": tool, "key": raw_key, "family": family(tool)}
        if src not in it["sources"]:
            it["sources"].append(src)

    def add_raw(self, key, value, source, tool, group_hint=None):
        label, group = canon(key)
        if not label:
            if group_hint is None:
                return
            label, group = key.strip(), group_hint
        self.add(label, group, value, source, tool, key)

    def result(self):
        order = {l: i for i, (l, _, _) in enumerate(CANON)}
        return sorted(self.items.values(), key=lambda x: (GROUPS.index(x["group"]) if x["group"] in GROUPS else 9,
                                                          order.get(x["label"], 99), x["label"], x["value"]))


# ------------------------------------------------------------------------------ LEAPP DeviceInfo.html
CAT_RE = re.compile(r"<b>---\s*<u>(.*?)</u>\s*---</b>", re.S)


def leapp_devinfo(path: Path, col: Collector, tool: str):
    """Parse the DeviceInfo.html that iLEAPP/ALEAPP write with device_info(category, label, value, source)."""
    t = path.read_text("utf-8", "replace")
    hints = {"cellular": "Cellular", "network": "Network", "device information": "Device", "settings": "Device",
             "itunes backup information": "Device", "advertising identifier": "Device", "accounts": "Accounts",
             "user accounts": "Accounts"}
    clean = lambda x: _html.unescape(re.sub(r"<.*?>", "", x)).strip()
    parts = CAT_RE.split(t)            # [pre, cat1, body1, cat2, body2 ...]
    for i in range(1, len(parts) - 1, 2):
        cat, body = clean(parts[i]), parts[i + 1]
        for m in re.finditer(r"<li><b>(.*?):</b>(.*?)(?=<li><b>|\Z)", body, re.S):
            label = clean(m.group(1))
            for v, src, art in re.findall(r"([^<>]*?)\s*<span title=\"(.*?)\"[^>]*>\s*<i>\(Source: (.*?)\)</i>", m.group(2), re.S):
                v = clean(v)
                lab, grp = canon(label)
                if not lab:
                    if NOISE.search(label):
                        continue
                    lab, grp = label, hints.get(cat.lower(), "Other identifiers")
                col.add(lab, grp, v, clean(src) or str(path), f"{tool} ({clean(art)})", f"{cat}: {label}")


# ------------------------------------------------------------------------------ evidence files
def _plist(p: Path) -> dict:
    try:
        with open(p, "rb") as f:
            d = plistlib.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def backup_info(ev, col: Collector):
    root = Path(ev["path"])
    if root.is_file():
        root = root.parent
    for p in [root / "Info.plist", *list(root.glob("*/Info.plist"))[:4]]:
        if p.is_file():
            _backup_plist(p, col)


def _backup_plist(p: Path, col: Collector):
    d = _plist(p)
    for k in ("Device Name", "Display Name", "Product Type", "Product Name", "Product Version", "Build Version",
              "Serial Number", "IMEI", "IMEI 2", "MEID", "Phone Number", "ICCID", "Unique Identifier", "Target Identifier",
              "GUID", "Last Backup Date"):
        if k in d:
            col.add_raw(k, d[k], str(p), "iTunes backup Info.plist")
    for k, v in (d.get("Lockdown") or {}).items() if isinstance(d.get("Lockdown"), dict) else []:
        if isinstance(v, (str, int)):
            col.add_raw(k, v, str(p), "iTunes backup Info.plist (Lockdown)")


def _find(con, patterns, limit=6):
    out = []
    for pat in patterns:
        out += [dict(r) for r in con.execute("SELECT id, ev, node, path, name, deleted FROM files WHERE lower(path) LIKE ? "
                                             "AND deleted=0 ORDER BY length(path) LIMIT ?", (pat.lower(), limit))]
    return out


def from_catalog(case, ev, col: Collector, log=None):
    con = catalog.connect(case)
    if not con:
        return
    try:
        rows = lambda pats: [r for r in _find(con, pats) if r["ev"] == ev["id"]]
        mat = lambda r: fsview.materialize(case, ev, r["node"])
        # ---- iOS
        for r in rows(["%System/Library/CoreServices/SystemVersion.plist"]):
            d = _plist(mat(r))
            col.add("Software version", "Device", d.get("ProductVersion"), r["path"], "SystemVersion.plist")
            col.add("Build", "Device", d.get("ProductBuildVersion"), r["path"], "SystemVersion.plist")
            if d:
                col.add("Make / manufacturer", "Device", "Apple",
                        r["path"], "SystemVersion.plist (Apple file system)")
        for r in rows(["%root/Library/Lockdown/data_ark.plist"]):
            d = _plist(mat(r))
            for k, v in d.items():
                if isinstance(v, (str, int)) and re.search(r"DeviceName|TimeZone|SerialNumber|UniqueDeviceID", k):
                    col.add_raw(k.split("-")[-1], v, r["path"], "Lockdown data_ark.plist")
        for r in rows(["%Library/Accounts/Accounts3.sqlite"]):
            try:
                c2 = sqlite3.connect(f"file:{mat(r).as_posix()}?mode=ro", uri=True)
                for user, typ in c2.execute("SELECT a.ZUSERNAME, t.ZACCOUNTTYPEDESCRIPTION FROM ZACCOUNT a LEFT JOIN "
                                            "ZACCOUNTTYPE t ON t.Z_PK=a.ZACCOUNTTYPE WHERE a.ZUSERNAME IS NOT NULL"):
                    t = (typ or "").lower()
                    label = "Apple ID / iCloud account" if ("icloud" in t or "apple" in t or "itunes" in t) else \
                        "Google account" if "google" in t or "gmail" in t else \
                        "Microsoft account" if ("exchange" in t or "outlook" in t or "microsoft" in t) else None
                    if label:
                        col.add(label, "Accounts", user, r["path"], f"Accounts3.sqlite ({typ})")
                    elif user and "@" in str(user):
                        col.add(f"{typ or 'Other'} account", "Accounts", user, r["path"], "Accounts3.sqlite")
                c2.close()
            except sqlite3.Error:
                pass
        # ---- macOS
        if ev["type"] == "macos_fs":
            for r in rows(["%System/Library/CoreServices/SystemVersion.plist"]):
                d = _plist(mat(r))
                col.add("macOS version", "Device", d.get("ProductUserVisibleVersion") or d.get("ProductVersion"),
                        r["path"], "SystemVersion.plist")
                col.add("Build", "Device", d.get("ProductBuildVersion"), r["path"], "SystemVersion.plist")
            for r in rows(["%Library/Preferences/SystemConfiguration/preferences.plist"]):
                d = _plist(mat(r))
                sysd = (d.get("System") or {}).get("System", {}) if isinstance(d.get("System"), dict) else {}
                col.add("Computer name", "Network", sysd.get("ComputerName"), r["path"], "SystemConfiguration preferences.plist")
                col.add("Local host name", "Network", sysd.get("HostName") or sysd.get("LocalHostName"), r["path"],
                        "SystemConfiguration preferences.plist")
            for r in rows(["%private/var/db/dslocal/nodes/Default/users/%.plist"])[:60]:
                nm = Path(r["name"]).stem
                if nm and not nm.startswith("_") and nm not in ("daemon", "nobody", "root"):
                    col.add("macOS user account", "Accounts", nm, r["path"], "dslocal user record")
            for r in rows(["%Library/Preferences/com.apple.SystemProfiler.plist",
                           "%private/var/db/SystemPolicyConfiguration/%"])[:4]:
                d = _plist(mat(r))
                for k, v in (d.items() if isinstance(d, dict) else []):
                    if isinstance(v, str) and re.search(r"serial|hardware uuid|model", k, re.I):
                        lab, grp = canon(k)
                        if lab:
                            col.add(lab, grp, v, r["path"], "SystemProfiler plist")
        # ---- Android
        for r in rows(["%system/build.prop", "%vendor/build.prop", "%system/system/build.prop"]):
            try:
                text = mat(r).read_text("utf-8", "replace")
            except OSError:
                continue
            props = dict(re.findall(r"^\s*([\w.]+)\s*=\s*(.*?)\s*$", text, re.M))
            for k, label in (("ro.product.manufacturer", "Make / manufacturer"), ("ro.product.system.manufacturer", "Make / manufacturer"),
                             ("ro.product.brand", "Make / manufacturer"), ("ro.product.model", "Model"),
                             ("ro.product.system.model", "Model"), ("ro.product.vendor.model", "Model"),
                             ("ro.build.version.release", "Software version"), ("ro.system.build.version.release", "Software version"),
                             ("ro.build.display.id", "Build"), ("ro.build.fingerprint", "Build"), ("ro.system.build.fingerprint", "Build"),
                             ("ro.build.version.security_patch", "Security patch"), ("ro.serialno", "Serial number"),
                             ("ro.boot.serialno", "Serial number"), ("ro.product.device", "Model")):
                if props.get(k):
                    col.add(label, "Device", props[k], r["path"], f"build.prop ({k})")
        for r in rows(["%system_ce/0/accounts_ce.db", "%system/users/0/accounts.db", "%system_de/0/accounts_de.db"]):
            try:
                c2 = sqlite3.connect(f"file:{mat(r).as_posix()}?mode=ro", uri=True)
                for name, typ in c2.execute("SELECT name, type FROM accounts"):
                    t = (typ or "").lower()
                    label = "Google account" if "google" in t else "Microsoft account" if ("microsoft" in t or "outlook" in t) else \
                        "Samsung account" if "samsung" in t else None
                    if label:
                        col.add(label, "Accounts", name, r["path"], f"Android accounts ({typ})")
                    elif name and ("@" in str(name) or len(str(name)) < 60):
                        col.add(f"Account ({typ})", "Accounts", name, r["path"], "Android accounts")
                c2.close()
            except sqlite3.Error:
                pass
        for r in rows(["%com.android.providers.telephony/databases/telephony.db"]):
            try:
                c2 = sqlite3.connect(f"file:{mat(r).as_posix()}?mode=ro", uri=True)
                cols = [x[1] for x in c2.execute("PRAGMA table_info(siminfo)")]
                for row in c2.execute("SELECT * FROM siminfo"):
                    d = dict(zip(cols, row))
                    col.add("ICCID", "Cellular", d.get("icc_id"), r["path"], "telephony.db siminfo")
                    col.add("Phone number", "Cellular", d.get("number"), r["path"], "telephony.db siminfo")
                    col.add("IMSI", "Cellular", d.get("imsi"), r["path"], "telephony.db siminfo")
                    col.add("Carrier", "Cellular", d.get("carrier_name") or d.get("display_name"), r["path"], "telephony.db siminfo")
                c2.close()
            except sqlite3.Error:
                pass
        for r in rows(["%misc/bluedroid/bt_config.conf", "%misc/bluetooth/bt_config.conf"]):
            try:
                text = mat(r).read_text("utf-8", "replace")
            except OSError:
                continue
            m = re.search(r"\[Adapter\](.*?)(?:\n\[|\Z)", text, re.S)
            if m:
                a = dict(re.findall(r"^\s*(\w+)\s*=\s*(.*?)\s*$", m.group(1), re.M))
                col.add("Device name", "Device", a.get("Name"), r["path"], "bt_config.conf")
                col.add("Bluetooth MAC address", "Network", a.get("Address"), r["path"], "bt_config.conf")
        for r in rows(["%system/users/0/settings_secure.xml"]):
            try:
                text = mat(r).read_bytes()
            except OSError:
                continue
            if text.startswith(b"<?xml"):
                m = re.search(rb'name="android_id" value="([0-9a-fA-F]+)"', text)
                if m:
                    col.add("Android ID", "Device", m.group(1).decode(), r["path"], "settings_secure.xml")
        # ---- photos taken with Meta (Ray-Ban) glasses
        try:
            r = con.execute("SELECT count(*), min(taken), max(taken), max(model) FROM media_exif WHERE ev=? AND "
                            "(lower(make) LIKE 'meta%' OR lower(model) LIKE '%ray-ban%' OR lower(model) LIKE '%meta smart glasses%')",
                            (ev["id"],)).fetchone()
            if r and r[0]:
                col.add("Photos taken with Meta glasses", "Connected wearables",
                        f"{r[0]} photo(s), EXIF model {r[3]}" + (f", {r[1]} → {r[2]}" if r[1] else ""),
                        "media_exif (catalog)", "Photo EXIF Make/Model")
        except sqlite3.Error:
            pass
        # ---- Windows registry
        hives = [dict(x) for x in con.execute("SELECT id, ev, node, path, name FROM files WHERE ev=? AND deleted=0 AND "
                                              "upper(name) IN ('SYSTEM','SOFTWARE','SAM','NTUSER.DAT') AND size > 4096 "
                                              "AND lower(path) NOT LIKE '%regback%' AND lower(path) NOT LIKE '%systemprofile%' "
                                              "ORDER BY length(path)", (ev["id"],))]
        for h in hives:
            try:
                registry(mat(h), h["name"].upper(), h["path"], col)
            except Exception as e:  # noqa: BLE001
                if log:
                    log.write(f"[devinfo] {h['path']}: {e}\n")
    finally:
        con.close()


def registry(p: Path, name: str, src: str, col: Collector):
    try:
        from Registry import Registry
    except ImportError:
        return
    reg = Registry.Registry(str(p))

    def val(k, n):
        try:
            return k.value(n).value()
        except Exception:  # noqa: BLE001
            return None

    def key(path):
        try:
            return reg.open(path)
        except Exception:  # noqa: BLE001
            return None
    tool = f"registry {name}"
    if name == "SYSTEM":
        sel = key("Select")
        cs = f"ControlSet{int(val(sel, 'Current') or 1):03d}" if sel else "ControlSet001"
        k = key(f"{cs}\\Control\\ComputerName\\ComputerName")
        if k:
            col.add("Computer name", "Network", val(k, "ComputerName"), src, tool)
        k = key(f"{cs}\\Control\\TimeZoneInformation")
        if k:
            col.add("Time zone", "Device", val(k, "TimeZoneKeyName") or val(k, "StandardName"), src, tool)
        k = key(f"{cs}\\Control\\SystemInformation")
        if k:
            col.add("Make / manufacturer", "Device", val(k, "SystemManufacturer"), src, tool)
            col.add("Model", "Device", val(k, "SystemProductName"), src, tool)
            col.add("BIOS version", "Device", val(k, "BIOSVersion"), src, tool)
        k = key(f"{cs}\\Services\\Tcpip\\Parameters")
        if k:
            col.add("Computer name", "Network", val(k, "Hostname"), src, tool)
            col.add("Domain", "Network", val(k, "Domain") or val(k, "DhcpDomain"), src, tool)
        k = key(f"{cs}\\Services\\Tcpip\\Parameters\\Interfaces")
        cands = []
        if k:
            for i in k.subkeys():
                sip = val(i, "IPAddress")
                if isinstance(sip, list):
                    sip = next((x for x in sip if x and x != "0.0.0.0"), None)
                dip = val(i, "DhcpIPAddress")
                dip = dip if dip and dip != "0.0.0.0" else None
                ip = dip or sip
                if not ip:
                    continue
                lease = val(i, "LeaseObtainedTime")
                if isinstance(lease, int) and lease > 0:
                    cands.append((lease, ip, i.name(), "DHCP lease obtained"))
                else:
                    cands.append((i.timestamp().replace(tzinfo=dt.timezone.utc).timestamp(), ip, i.name(),
                                  "static, interface key written" if not dip else "DHCP, interface key written"))
        cands.sort(reverse=True)
        for n, (when, ip, iface, how) in enumerate(cands):
            w = dt.datetime.fromtimestamp(when, dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            col.add("Last IP address" if n == 0 else "Other IP address", "Network", f"{ip}  ({how} {w})", src,
                    f"{tool} Tcpip interface {iface}")
    if name == "SOFTWARE":
        k = key("Microsoft\\Windows NT\\CurrentVersion")
        if k:
            pn, dv, cb, ubr = val(k, "ProductName"), val(k, "DisplayVersion") or val(k, "ReleaseId"), val(k, "CurrentBuild"), val(k, "UBR")
            if pn and cb and int(str(cb) or 0) >= 22000 and "Windows 10" in str(pn):
                pn = str(pn).replace("Windows 10", "Windows 11")      # Windows 11 still says 10 in ProductName
            col.add("Software version", "Device", " ".join(str(x) for x in (pn, dv) if x), src, tool)
            col.add("Build", "Device", f"{cb}.{ubr}" if cb and ubr is not None else cb, src, tool)
            col.add("Registered owner", "Device", val(k, "RegisteredOwner"), src, tool)
            col.add("Registered owner", "Device", val(k, "RegisteredOrganization"), src, tool + " (organization)")
            col.add("Product ID", "Device", val(k, "ProductId"), src, tool)
            k2 = key("Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI")
            if k2:
                col.add("Last logged-on user", "Accounts", val(k2, "LastLoggedOnUser"), src, tool + " LogonUI")
                col.add("Last logged-on user", "Accounts", val(k2, "LastLoggedOnDisplayName"), src, tool + " LogonUI (display name)")
            idt = val(k, "InstallDate")
            if isinstance(idt, int) and idt > 0:
                col.add("Install date", "Device", dt.datetime.fromtimestamp(idt, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"), src, tool)
    if name == "SAM":
        k = key("SAM\\Domains\\Account\\Users\\Names")
        if k:
            for u in k.subkeys():
                builtin = u.name() in ("Guest", "DefaultAccount", "WDAGUtilityAccount", "defaultuser0", "defaultuser100000")
                col.add("Windows user account", "Accounts", u.name() + ("  (built-in)" if builtin else ""), src, tool)
        k = key("SAM\\Domains\\Account\\Users")
        if k:
            for u in k.subkeys():
                iu = val(u, "InternetUserName")
                if isinstance(iu, bytes):
                    iu = iu.decode("utf-16-le", "ignore").strip("\x00")
                if iu:
                    col.add("Microsoft account", "Accounts", iu, src, f"{tool} (InternetUserName)")
    if name == "NTUSER.DAT":
        k = key("Software\\Microsoft\\IdentityCRL\\UserExtendedProperties")
        if k:
            for u in k.subkeys():
                if "@" in u.name():
                    col.add("Microsoft account", "Accounts", u.name(), src, f"{tool} IdentityCRL")
        m = re.search(r"Users/([^/]+)/NTUSER\.DAT$", src, re.I)
        if m:
            col.add("Windows user account", "Accounts", m.group(1), src, "user profile folder")


# ------------------------------------------------------------------------------ parsed artifacts
KV_KEY = re.compile(r"^(key|property|name|label|field|item|setting|identifier|attribute)$", re.I)
KV_VAL = re.compile(r"^(value|data|setting value|val)$", re.I)
INTERESTING_TABLE = re.compile(r"(device|info|account|sim|build|identif|system|lockdown|carrier|owner|properties|cellular|"
                               r"phone|operating system|user)", re.I)


def from_artifacts(store, ev_id, col: Collector):
    with store.lock:
        tables = [dict(r) for r in store.db.execute("SELECT id, tbl, tool, name, columns FROM tables WHERE evidence=?", (ev_id,))]
    for t in tables:
        if t["tool"] == "metaai":
            if re.search(r"meta.*glasses.*identifier", t["name"], re.I):  # IWMSAN "&" or old "and"
                with store.lock:
                    rows = store.db.execute(f'SELECT * FROM "{t["tbl"]}" LIMIT 500').fetchall()
                cols = json.loads(t["columns"] or "[]")
                for r in rows:
                    v = dict(zip(cols, list(r)[1:]))
                    lab = str(v.get("Identifier") or "")
                    acct = bool(re.search(r"(user ?name|e-mail|account|user id|social|imported)", lab, re.I))
                    col.add(lab, "Accounts" if acct else "Connected wearables", v.get("Value"), v.get("Source") or t["name"],
                            f"Meta AI parser ({v.get('Found in')})")
            continue
        if t["tool"] == "spectacular" and re.search(r"(account|identifier)", t["name"], re.I):
            cols = json.loads(t["columns"] or "[]")
            kc = next((c for c in cols if c.lower() in ("field", "key")), None)
            vc = next((c for c in cols if c.lower() == "value"), None)
            if kc and vc:
                with store.lock:
                    rows = store.db.execute(f'SELECT * FROM "{t["tbl"]}" LIMIT 3000').fetchall()
                for r in rows:
                    v = dict(zip(cols, list(r)[1:]))
                    k = str(v.get(kc) or "")
                    if "account" in t["name"].lower() and re.search(r"(user ?name|e-?mail|account_?id|^name$)", k, re.I):
                        lab = "Meta AI account e-mail" if EMAIL.fullmatch(str(v.get(vc) or "").strip()) else \
                            ("Meta AI username" if re.search(r"user ?name|^name$", k, re.I) else "Meta account ID")
                        col.add(lab, "Accounts", v.get(vc), v.get("source_path") or t["name"], f"SpecTacular ({t['name']})", k)
                    elif re.search(r"serial|firmware|device_?id|model", k, re.I):
                        col.add(f"Glasses {k.split('.')[-1].replace('_', ' ')}", "Connected wearables", v.get(vc),
                                v.get("source_path") or t["name"], f"SpecTacular ({t['name']})", k)
            continue
        if not INTERESTING_TABLE.search(t["name"]) or SKIP_TABLE.search(t["name"]) or t["tool"] in ("inventory", "tsk", "search", "exif", "ocr", "clip"):
            continue
        cols = json.loads(t["columns"] or "[]")
        kcol = next((c for c in cols if KV_KEY.match(c.strip())), None)
        vcol = next((c for c in cols if KV_VAL.match(c.strip())), None)
        with store.lock:
            rows = store.db.execute(f'SELECT * FROM "{t["tbl"]}" LIMIT 3000').fetchall()
        src = f"{t['name']}"
        for r in rows:
            vals = dict(zip(cols, list(r)[1:]))
            if kcol and vcol:
                col.add_raw(str(vals.get(kcol) or ""), vals.get(vcol), src, t["tool"])
            else:
                for c in cols:
                    label, group = canon(c)
                    if label and len(rows) <= 50:          # wide tables: only small ones are device facts
                        col.add(label, group, vals.get(c), src, t["tool"], c)
                if re.search(r"account", t["name"], re.I):
                    acct = next((vals.get(c) for c in cols if re.search(r"(user ?name|account ?name|email|^name$)", c, re.I)
                                 and vals.get(c)), None)
                    typ = " ".join(str(vals.get(c) or "") for c in cols if re.search(r"(type|service|provider|domain)", c, re.I))
                    if acct:
                        tl = typ.lower()
                        label = "Google account" if "google" in tl else "Apple ID / iCloud account" if ("icloud" in tl or "apple" in tl) \
                            else "Microsoft account" if ("microsoft" in tl or "outlook" in tl or "live" in tl) else None
                        if label:
                            col.add(label, "Accounts", acct, src, t["tool"])


SKIP_TABLE = re.compile(r"(usb|bluetooth|paired|connected|wifi|wi-fi|network list|known networks|contacts|call|sms|message|"
                        r"installed app|application|keyword|timeline|cast|car|vehicle|beacon)", re.I)


# ------------------------------------------------------------------------------ Fuji (macOS) report
def fuji_devinfo(frep: dict, col: Collector):
    """Identifiers from a parsed Fuji acquisition report (core/fuji.parse)."""
    from .fuji import HW_MAP
    src = frep.get("report_path") or "Fuji report"
    col.add("Make / manufacturer", "Device", "Apple", src, "Fuji report")
    col.add("Acquisition method", "Device", frep.get("method"), src, "Fuji report")
    col.add("macOS version", "Device", frep.get("macos"), src, "Fuji report")
    hw = frep.get("hardware") or {}
    for label, rx, *const in HW_MAP:
        if const:
            continue
        for k, v in hw.items():
            if re.search(rx, k, re.I):
                grp = "Network" if "computer name" in label.lower() else "Device"
                col.add(label, grp, v, src, f"Fuji report ({k})")
                break
    for k, v in hw.items():
        if re.search(r"(serial number|hardware uuid|provisioning udid|ecid|imei|wi-?fi|bluetooth|model)", k, re.I):
            lab, grp = canon(k)
            if lab:
                col.add(lab, grp, v, src, f"Fuji report ({k})")


# ------------------------------------------------------------------------------ entry point
def _signature(case) -> str:
    jobs = [j for j in case.jobs(5000) if j["status"] == "done"]
    cp = catalog.db_path(case)
    return f"v2|{len(jobs)}|{max((j['ended'] or '' for j in jobs), default='')}|{cp.stat().st_mtime if cp.exists() else 0}|" \
           f"{len(case.evidence_list())}"


def identify(case, refresh=False, log=None) -> dict:
    cache = case.root / "device_ids.json"
    sig = _signature(case)
    if cache.exists() and not refresh:
        try:
            d = json.loads(cache.read_text("utf-8"))
            if d.get("signature") == sig:
                return d
        except ValueError:
            pass
    out = []
    jobs = case.jobs(5000)
    for ev in case.evidence_list():
        if ev.get("source") == "carved":
            continue
        col = Collector()
        for j in jobs:
            if j["evidence"] != ev["id"] or j["status"] != "done" or j["module"] not in ("ileapp", "aleapp", "dleapp", "rleapp"):
                continue
            lbl = {"ileapp": "iLEAPP", "aleapp": "ALEAPP", "dleapp": "DLEAPP", "rleapp": "RLEAPP"}[j["module"]]
            for p in Path(j["outdir"]).rglob("DeviceInfo.html"):
                try:
                    leapp_devinfo(p, col, lbl)
                except OSError:
                    pass
        try:
            frep = (ev.get("details") or {}).get("fuji")
            if frep:
                fuji_devinfo(frep, col)
            if ev["type"] == "ios_backup" or Path(ev["path"]).is_dir():
                backup_info(ev, col)
            from_catalog(case, ev, col, log)
        except Exception as e:  # noqa: BLE001
            if log:
                log.write(f"[devinfo] {ev['id']}: {e}\n")
        try:
            from_artifacts(case.store, ev["id"], col)
        except Exception:  # noqa: BLE001
            pass
        items = col.result()
        out.append({"ev": ev["id"], "name": ev["name"], "type": ev["details"].get("label") or ev["type"],
                    "items": items, "headline": headline(items)})
    d = {"signature": sig, "updated": dt.datetime.now().isoformat(timespec="seconds"), "devices": out}
    try:
        cache.write_text(json.dumps(d, indent=1, default=str), "utf-8")
    except OSError:
        pass
    return d


def headline(items) -> str:
    first = {}
    for it in items:
        first.setdefault(it["label"], it["value"])
    parts = [first.get("Make / manufacturer"), first.get("Model"), first.get("Software version")]
    name = first.get("Device name") or first.get("Computer name")
    s = " ".join(p for p in parts if p)
    return f"{name} — {s}" if name and s else (name or s or "")
