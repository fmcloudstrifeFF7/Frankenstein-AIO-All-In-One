"""Locate (and parse where possible) credential stores in an extraction:
iOS keychain (keychain-2.db + any decrypted keychain dumps), Android keystore / credential dirs.
Raw hardware-protected stores can't be decrypted offline without the device keybag/passcode — Igor surfaces
them with their status and parses any already-decrypted dumps a tool left alongside the extraction."""
from __future__ import annotations
import os, plistlib, re, sqlite3
from pathlib import Path

def _walkfind(root, names=None, dir_suffix=None, maxhits=20):
    out = []
    names = set(n.lower() for n in (names or []))
    ds = (dir_suffix or "").lower()
    for dp, _dn, fns in os.walk(root):
        dpl = Path(dp).as_posix().lower()
        if ds and ds in dpl:
            for fn in fns:
                out.append(Path(dp) / fn)
                if len(out) >= maxhits: return out
        if names:
            for fn in fns:
                if fn.lower() in names:
                    out.append(Path(dp) / fn)
                    if len(out) >= maxhits: return out
    return out

_CLASS_LABEL = {"genp": "Generic Password", "inet": "Internet Password",
                "keys": "Key", "cert": "Certificate", "item": "Item"}


def _decode_value(v):
    """Decode a keychain v_Data blob into readable text where possible."""
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, (bytes, bytearray)):
        b = bytes(v)
        if not b:
            return ""
        if b[:6] == b"bplist" or b[:5] == b"<?xml":
            return f"<structured plist, {len(b)} bytes>"
        try:
            s = b.decode("utf-8")
            if s.isprintable() or all(31 < ord(c) < 127 or c in "\t\n\r" for c in s):
                return s
        except UnicodeDecodeError:
            pass
        return f"<{len(b)} bytes binary>"
    return str(v)


def _parse_keychain_plist(fp):
    try:
        with open(fp, "rb") as f:
            d = plistlib.load(f)
    except Exception:  # noqa: BLE001
        return None
    items = []

    def grab(lst, kind):
        for e in lst or []:
            if not isinstance(e, dict):
                continue
            items.append({
                "class": _CLASS_LABEL.get(kind, kind),
                "account": str(e.get("acct", e.get("account", "")) or ""),
                "service": str(e.get("svce", e.get("service", e.get("srvr", ""))) or ""),
                "access_group": str(e.get("agrp", "") or ""),
                "label": str(e.get("labl", "") or ""),
                "value": _decode_value(e.get("v_Data", e.get("data", e.get("v_data")))),
                "protection": str(e.get("pdmn", "") or ""),
                "created": str(e.get("cdat", "") or ""),
                "modified": str(e.get("mdat", "") or ""),
                "synced": bool(e.get("sync", 0)),
            })
    if isinstance(d, dict):
        for k in ("genp", "inet", "keys", "cert"):
            grab(d.get(k), k)
    elif isinstance(d, list):
        grab(d, "item")
    return items or None


def _parse_passwords_txt(fp):
    """Parse a decoded keychain 'passwords.txt' export into entries."""
    try:
        text = Path(fp).read_text("utf-8", "replace")
    except OSError:
        return None
    entries = []
    cls = "Keychain"
    cur = {}

    def flush():
        if cur.get("value") or cur.get("account") or cur.get("service"):
            entries.append({"class": cls, "account": cur.get("account", ""),
                            "service": cur.get("service", ""), "access_group": cur.get("agrp", ""),
                            "label": cur.get("label", ""), "value": cur.get("value", ""),
                            "created": cur.get("created", ""), "modified": cur.get("modified", "")})
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.startswith("====") and line.endswith("===="):
            flush(); cur = {}
            cls = line.strip("= ").strip() or "Keychain"
            continue
        if line.startswith("----"):
            flush(); cur = {}
            continue
        s = line.strip()
        if s.startswith("Creation Date:"): cur["created"] = s.split(":", 1)[1].strip()
        elif s.startswith("Modification Date:"): cur["modified"] = s.split(":", 1)[1].strip()
        elif s.startswith("Service:"): cur["service"] = s.split(":", 1)[1].strip()
        elif s.startswith("Access Group:"): cur["agrp"] = s.split(":", 1)[1].strip()
        elif s.startswith("Account:"): cur["account"] = s.split(":", 1)[1].strip()
        elif s.startswith("Label:"): cur["label"] = s.split(":", 1)[1].strip()
        elif s.startswith("Item value:"): cur["value"] = s.split(":", 1)[1].strip()
    flush()
    return entries or None


def _parse_android_keystore(path):
    """List an Android keystore export (zip or folder). Key material is hardware-backed;
    Igor enumerates the stored key blobs (aliases/UIDs) rather than extracting secrets."""
    import zipfile
    p = Path(path)
    entries = []
    try:
        if p.is_file() and zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as z:
                for n in z.namelist():
                    if n.endswith("/"):
                        continue
                    info = z.getinfo(n)
                    entries.append({"alias": Path(n).name, "path": n, "size": info.file_size,
                                    "note": "hardware-backed key blob"})
        elif p.is_dir():
            for dp, _dn, fns in os.walk(p):
                for fn in fns:
                    fp = Path(dp) / fn
                    entries.append({"alias": fn, "path": str(fp.relative_to(p)),
                                    "size": fp.stat().st_size if fp.exists() else 0,
                                    "note": "hardware-backed key blob"})
        elif p.is_file():
            entries.append({"alias": p.name, "path": str(p), "size": p.stat().st_size,
                            "note": "keystore blob"})
    except (OSError, zipfile.BadZipFile):
        return None
    return entries or None


def _keystore_json_bytes(path):
    """Return the raw bytes of a Graykey-style keystore export (zip member, file, or
    the first JSON file in a folder). These exports hold tool-*decrypted* app secrets."""
    import zipfile
    p = Path(path)
    try:
        if p.is_file() and zipfile.is_zipfile(p):
            with zipfile.ZipFile(p) as z:
                for n in z.namelist():
                    if n.endswith("/"):
                        continue
                    b = z.read(n)
                    if b[:1] in (b"{", b"["):
                        return b
                # single-member export (e.g. 'android_keystore')
                names = [n for n in z.namelist() if not n.endswith("/")]
                if names:
                    return z.read(names[0])
        elif p.is_dir():
            for dp, _dn, fns in os.walk(p):
                for fn in fns:
                    try:
                        b = (Path(dp) / fn).read_bytes()
                    except OSError:
                        continue
                    if b[:1] in (b"{", b"["):
                        return b
        elif p.is_file():
            return p.read_bytes()
    except Exception:  # noqa: BLE001
        return None
    return None


def app_secrets(path):
    """Extract tool-decrypted application secrets from a keystore/keychain export.
    Returns {package: {description: decrypted_hex}}. Parses the JSON when possible,
    and falls back to a regex sweep (the field order Graykey emits) so a slightly
    different export layout still yields the Signal key."""
    import json
    raw = _keystore_json_bytes(path)
    if not raw:
        return {}
    out = {}
    try:
        d = json.loads(raw)
        if isinstance(d, dict):
            for pkg, entries in d.items():
                if isinstance(entries, list):
                    for e in entries:
                        desc = (e.get("description") or "").strip()
                        val = (e.get("decrypted_data") or e.get("decryptedData") or "").strip()
                        if desc and val:
                            out.setdefault(pkg, {})[_short_desc(desc)] = val
            if out:
                return out
    except Exception:  # noqa: BLE001
        pass
    # regex fallback: find "<pkg>": [ ... "description": "...", ... "decrypted_data": "<hex>"
    text = raw.decode("utf-8", "replace")
    for m in re.finditer(r'"description"\s*:\s*"([^"]+)"\s*,\s*(?:"key_name"\s*:\s*"[^"]*"\s*,\s*)?'
                         r'"encrypted_data"\s*:\s*"[^"]*"\s*,\s*"decrypted_data"\s*:\s*"([0-9a-fA-F]+)"', text):
        desc, val = m.group(1), m.group(2)
        # nearest preceding package key
        pkg_m = None
        for pm in re.finditer(r'"([A-Za-z0-9_.]+)"\s*:\s*\[', text[:m.start()]):
            pkg_m = pm
        pkg = pkg_m.group(1) if pkg_m else "(unknown)"
        out.setdefault(pkg, {})[_short_desc(desc)] = val
    return out


def _short_desc(desc):
    """Normalize a keystore entry description to its secret name (e.g. the part after ':')."""
    d = desc.strip()
    if ":" in d:
        d = d.split(":", 1)[0].strip()
    return d


def signal_db_key(secrets_map):
    """Return the Signal SQLCipher passphrase (hex) from an app_secrets() map, or None."""
    for pkg, entries in (secrets_map or {}).items():
        if "thoughtcrime" in pkg.lower() or "securesms" in pkg.lower():
            for k, v in entries.items():
                if "pref_database_encrypted_secret" in k:
                    return v
    # some exports don't nest by package
    for pkg, entries in (secrets_map or {}).items():
        for k, v in entries.items():
            if "pref_database_encrypted_secret" in k:
                return v
    return None


def parse_aux(path, platform):
    """Parse a user-supplied keychain (iOS) or keystore (Android) alongside an FFS.
    Returns a dict merged into result['secrets']."""
    p = Path(path)
    out = {}
    if not p.exists():
        return {"aux_error": f"not found: {path}"}
    low = p.name.lower()
    if platform == "ios":
        kc = None
        if low.endswith(".plist"):
            kc = _parse_keychain_plist(p)
        elif low.endswith(".txt"):
            kc = _parse_passwords_txt(p)
        else:
            # a folder/zip: look inside for a keychain plist or passwords.txt
            import zipfile, tempfile
            if p.is_file() and zipfile.is_zipfile(p):
                td = Path(tempfile.mkdtemp(prefix="igor_kc_"))
                with zipfile.ZipFile(p) as z: z.extractall(td)
                p = td
            if p.is_dir():
                for cand in _walkfind(p, names={"keychain.plist"}, maxhits=1):
                    kc = _parse_keychain_plist(cand)
                if not kc:
                    for cand in _walkfind(p, names={"passwords.txt"}, maxhits=1):
                        kc = _parse_passwords_txt(cand)
        if kc is not None:
            out["keychain"] = kc
            out["keychain_source"] = str(path)
        else:
            out["aux_error"] = f"could not parse keychain from {p.name}"
    else:
        ks = _parse_android_keystore(p)
        if ks is not None:
            out["keystore"] = ks
            out["keystore_source"] = str(path)
        else:
            out["aux_error"] = f"could not parse keystore from {p.name}"
    return out

def collect(root, platform):
    root = Path(root)
    res = {"items": []}
    if platform == "ios":
        for kc in _walkfind(root, names={"keychain-2.db"}, maxhits=3):
            res["items"].append({"kind": "iOS keychain (raw)", "path": str(kc),
                                 "status": "Encrypted — needs the device keybag + passcode (hardware-bound). Not decryptable offline."})
        # decrypted keychain dumps a FFS tool may have written alongside the extraction
        for dump in _walkfind(root, names={"keychain.plist", "keychaindump.plist", "backup_keychain.plist",
                                            "keychain_backup.plist", "decrypted_keychain.plist"}, maxhits=6):
            parsed = _parse_keychain_plist(dump)
            res["items"].append({"kind": "iOS keychain (decrypted dump)", "path": str(dump),
                                 "status": f"Parsed {len(parsed)} entries" if parsed else "Found (could not parse)",
                                 "entries": parsed or []})
    else:
        for f in _walkfind(root, dir_suffix="misc/keystore", maxhits=50):
            res["items"].append({"kind": "Android keystore (hardware-backed)", "path": str(f),
                                 "status": "Hardware-backed key blob — key material is not extractable offline."})
        for f in _walkfind(root, dir_suffix="misc/keychain", maxhits=50):
            res["items"].append({"kind": "Android keychain", "path": str(f), "status": "Found"})
        # credential sync / password stores worth flagging
        for cj in _walkfind(root, names={"accounts_ce.db", "accounts_de.db", "accounts.db"}, maxhits=5):
            res["items"].append({"kind": "Android accounts DB", "path": str(cj),
                                 "status": "Account records (see Device info); auth tokens are stored here."})
    return res
