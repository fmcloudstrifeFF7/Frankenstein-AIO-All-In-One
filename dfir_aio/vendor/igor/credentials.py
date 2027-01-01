"""App-lock / crackable-credential recovery.

Some apps store their own lock PIN or password as a hash in a plaintext prefs
file. Igor surfaces these as crackable credentials with the hash already split
out and the matching hashcat mode noted, so an examiner can recover the passcode
with an external cracker (e.g. hashcat).

First supported: Gallery Vault (com.thinkyeah.galleryvault) — shared_prefs/Kidd.xml
stores 'LockPin' as SHA-1(40 hex) + MD5(32 hex) concatenated (72 chars), plus the
account email and the hidden-media folder name. (AX300 Module 8.)
"""
from __future__ import annotations
import os
import re
from pathlib import Path


def _read(fp):
    try:
        return Path(fp).read_text("utf-8", "replace")
    except OSError:
        return ""


def _pref(xml, name):
    m = re.search(rf'name="{re.escape(name)}"\s*(?:value="([^"]*)"\s*/?>|>([^<]*)</(?:string|long|int|boolean)>)', xml)
    if not m:
        return None
    return (m.group(1) if m.group(1) is not None else m.group(2))


def _find_files(root, basename, dir_contains=None, maxhits=6):
    basename = basename.lower()
    dc = (dir_contains or "").lower()
    hits = []
    for dp, _dn, fns in os.walk(root):
        dpl = Path(dp).as_posix().lower()
        if dc and dc not in dpl:
            continue
        for fn in fns:
            if fn.lower() == basename:
                hits.append(Path(dp) / fn)
                if len(hits) >= maxhits:
                    return hits
    return hits


def _gallery_vault(root, out):
    seen = set()
    for kidd in _find_files(root, "Kidd.xml", "com.thinkyeah.galleryvault"):
        xml = _read(kidd)
        if "LockPin" not in xml:
            continue
        pin = (_pref(xml, "LockPin") or "").strip()
        email = (_pref(xml, "AuthenticationEmail") or "").strip()
        folder = (_pref(xml, "gallery_vault_folder") or "").strip()
        key = (pin, email)
        if key in seen:
            continue
        seen.add(key)
        entry = {"app": "Gallery Vault", "package": "com.thinkyeah.galleryvault",
                 "type": "App lock PIN", "source": str(kidd)}
        if email:
            entry["account_email"] = email
        if folder:
            entry["hidden_folder"] = folder
        # LockPin = SHA-1 (first 40 hex) + MD5 (next 32 hex)
        if pin and re.fullmatch(r"[0-9A-Fa-f]{72}", pin):
            sha1, md5 = pin[:40].upper(), pin[40:72].upper()
            entry.update({"lockpin_raw": pin,
                          "hash": sha1, "hash_type": "SHA-1", "hashcat_mode": 100,
                          "alt_hash": md5, "alt_hash_type": "MD5", "alt_hashcat_mode": 0,
                          "note": "PIN stored as SHA-1 + MD5. Crack the SHA-1 with "
                                  "hashcat -m 100 (mask -a 3 for a numeric PIN)."})
        elif pin:
            entry.update({"lockpin_raw": pin, "note": "LockPin present (unrecognized format)."})
        out.append(entry)


def collect(root, platform):
    """Return {'items': [...]} of crackable credentials found in the extraction."""
    root = Path(root)
    out = []
    if platform == "android":
        try:
            _gallery_vault(root, out)
        except Exception:  # noqa: BLE001
            pass
    return {"items": out}


def write_hashfile(entry, dest):
    """Write an entry's primary hash to `dest` (one line) for hashcat. Returns the path."""
    h = entry.get("hash")
    if not h:
        return None
    Path(dest).write_text(h + "\n", encoding="utf-8")
    return str(dest)
