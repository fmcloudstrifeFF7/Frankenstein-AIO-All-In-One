"""Usernames and passwords recovered from browsers — a forensic aggregator for the Evidence view.

This module does NOT crack or decrypt anything. It brings together, per data source:

1. Login / password records the installed parsers already produced (iLEAPP, ALEAPP, Dissect, ...):
   their saved-login, autofill and keychain artifacts, picked out of the artifact store by table and column names.
2. The browser credential-store files found in the file catalog, listed with their full paths, browser, profile and
   what each one holds — so the examiner knows exactly where the data lives and which tool/secret opens it:
     * Chromium family (Chrome, Edge, Brave, Opera, Vivaldi, Samsung Internet, Chromium, app WebViews):
       "Login Data", "Login Data For Account" (saved passwords), "Web Data" (autofill).
     * Firefox / Tor Browser: logins.json with key4.db (or the older key3.db / signons.sqlite).
     * Apple Safari / iCloud Keychain: keychain-2.db, and keychain dumps a full-file-system tool wrote alongside
       the extraction (keychain*.plist / backup_keychain*.plist).

The result feeds the "Usernames & passwords (browsers)" page under Evidence.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from . import catalog, fsview
from .config import IS_WINDOWS, MODULES_DIR

NOWIN = 0x08000000 if IS_WINDOWS else 0

# browser identified from a file path (first match wins)
BROWSER_PATTERNS = [
    ("Microsoft Edge", r"microsoft[/\\ ]*edge|msedge|com\.microsoft\.emmx"),
    ("Brave", r"bravesoftware|brave[-_ ]?browser|com\.brave"),
    ("Opera", r"opera software|com\.opera|opera_gx|operagx"),
    ("Vivaldi", r"vivaldi"),
    ("Samsung Internet", r"com\.sec\.android\.app\.sbrowser|sbrowser"),
    ("Yandex", r"yandex"),
    ("UC Browser", r"ucmobile|uc ?browser"),
    ("Tor Browser", r"tor ?browser|torbrowser"),
    ("Mozilla Firefox", r"mozilla|firefox|\.default-release|\.default\b"),
    ("Google Chrome", r"google[/\\ ]*chrome|com\.android\.chrome|chromium"),
    ("Apple Safari", r"safari|com\.apple\.safari|keychain"),
]

# browser credential / autofill stores recognised in the catalog, by file name
STORE_FILES = [
    # (name regex, holds, browser family, needs)
    (r"^login data( for account)?$", "Saved logins (usernames + passwords)", "chromium",
     "Passwords are encrypted per-OS: Windows DPAPI (the user's Windows login), macOS Keychain, or the Linux keyring; "
     "some older Android/WebView entries are stored in the clear."),
    (r"^web data$", "Autofill (names, e-mails, addresses) and some payment data", "chromium",
     "Autofill text is in the clear; card numbers are DPAPI/Keychain-encrypted."),
    (r"^logins\.json$", "Saved logins (usernames + passwords)", "firefox",
     "Decrypted with the profile's key4.db; protected further only if a Firefox primary password is set."),
    (r"^(key4\.db|key3\.db)$", "Firefox master key for logins.json", "firefox", "Pairs with logins.json in the same profile."),
    (r"^signons\.sqlite$", "Saved logins (older Firefox)", "firefox", "Pairs with key3.db."),
    (r"^keychain-2\.db$", "iOS keychain: Safari/app passwords, Wi-Fi, tokens", "apple",
     "Encrypted with hardware-bound keys; decrypted by the acquisition tool (e.g. checkm8/GrayKey) or from a decrypted keychain dump."),
    (r"keychain.*\.plist$|keychain.*dump", "Decrypted keychain dump (internet + generic passwords)", "apple",
     "Already-decrypted output a full-file-system tool wrote alongside the extraction."),
    (r"login\.keychain(-db)?$", "macOS login keychain", "apple", "Opened with the account password."),
]

# artifact-store tables that already hold recovered BROWSER credentials (by table name). Matched on the table
# name only - NOT on a broad group like "Accounts & Identity", which holds OS account artifacts (UserAssist,
# SAM, user profiles, COM registrations, Microsoft-account events ...) that are not browser logins.
CRED_TABLE = re.compile(r"(saved ?login|login ?data|web ?login|password|credential|keychain|autofill|"
                        r"stored ?account|wifi ?password)", re.I)
CRED_GROUP = {"Credentials"}
USER_COL = re.compile(r"(user ?name|user_?name|login|account|e-?mail|identity|origin_?url|url|website|service|realm|"
                      r"signon)", re.I)
# a real password column - not a key path, a modified/changed timestamp, a count, a hash, a GUID or a store name
PASS_COL = re.compile(r"(password|passwd|secret|value_?data|pwd)", re.I)
PASS_NOT = re.compile(r"(url|host|realm|id$|time|date|modif|chang|count|used|writ|creat|last|flag|type|"
                      r"hash|guid|path|store|block|strength|status|reuse)", re.I)
URL_COL = re.compile(r"(origin_?url|^url$|url$|website|service|realm|signon)", re.I)


def browser_of(path: str) -> str:
    low = (path or "").lower().replace("\\", "/")
    for name, rx in BROWSER_PATTERNS:
        if re.search(rx, low):
            return name
    return "Browser (unknown)"


def _profile(path: str) -> str:
    parts = (path or "").replace("\\", "/").split("/")
    for i, p in enumerate(parts):
        if re.fullmatch(r"(Default|Profile ?\d+|System Profile|Guest Profile)", p, re.I):
            return p
        if p.endswith((".default", ".default-release")) or re.search(r"\.default", p, re.I):
            return p
    return ""


def locate_stores(case) -> list[dict]:
    """Browser credential-store files present in the file catalog, with paths — nothing is opened."""
    con = catalog.connect(case)
    if not con:
        return []
    out = []
    try:
        rows = con.execute("SELECT ev, node, path, name, size, deleted, carved, md5, mtime FROM files "
                           "WHERE deleted=0 OR deleted=1 ORDER BY ev, path").fetchall()
    except Exception:  # noqa: BLE001
        con.close()
        return []
    con.close()
    for r in rows:
        nm = (r["name"] or "").lower()
        for rx, holds, fam, needs in STORE_FILES:
            if re.search(rx, nm):
                out.append({"ev": r["ev"], "node": r["node"], "path": r["path"], "name": r["name"],
                            "size": r["size"], "deleted": bool(r["deleted"]), "carved": bool(r["carved"]),
                            "md5": r["md5"], "mtime": catalog.iso(r["mtime"]),
                            "browser": browser_of(r["path"]), "profile": _profile(r["path"]),
                            "holds": holds, "family": fam, "needs": needs})
                break
    return out


def collect_records(store, ev_id: str | None = None) -> list[dict]:
    """Login/password rows the parsers already extracted, normalised to {browser, username, password, url, source...}."""
    with store.lock:
        q = "SELECT id, tbl, tool, grp, name, columns, evidence, source FROM tables WHERE rows>0"
        args = []
        if ev_id:
            q += " AND evidence=?"
            args.append(ev_id)
        tables = [dict(r) for r in store.db.execute(q, args)]
    out = []
    for t in tables:
        if not (CRED_TABLE.search(t["name"] or "") or t["grp"] in CRED_GROUP):
            continue
        cols = json.loads(t["columns"] or "[]")
        ucol = next((c for c in cols if re.search(r"(user ?name|user_?name|login$|account ?name|e-?mail)", c, re.I)), None)
        pcol = next((c for c in cols if PASS_COL.search(c) and not PASS_NOT.search(c)), None)
        urlcol = next((c for c in cols if URL_COL.search(c)), None)
        # a genuine browser-login table has a site/origin URL or an actual password column; without either this
        # is not a credential record (it's account/registry metadata that merely shares some column names).
        if not (pcol or urlcol):
            continue
        with store.lock:
            rows = store.db.execute(f'SELECT * FROM "{t["tbl"]}" LIMIT 5000').fetchall()
        for r in rows:
            v = dict(zip(cols, list(r)[1:]))
            user = str(v.get(ucol) or "").strip() if ucol else ""
            pw = str(v.get(pcol) or "").strip() if pcol else ""
            url = str(v.get(urlcol) or "").strip() if urlcol else ""
            if not (user or pw):
                continue
            out.append({"browser": browser_of((t["source"] or "") + " " + url + " " + (t["name"] or "")),
                        "username": user[:300], "password": pw[:300], "url": url[:400],
                        "tool": t["tool"], "artifact": t["name"], "ev": t["evidence"],
                        "source": t["source"] or "", "tid": t["id"], "rid": r[0]})
    return out


def _n(p: str) -> str:
    return (p or "").replace("\\", "/").lower()


def decrypt_chromium(case, password: str, log=None) -> dict:
    """Offline-decrypt Chrome/Edge saved passwords from the image: locate each profile's Login Data + Local State
    and the owning user's DPAPI master key(s), extract them, and run browserdecrypt.py (uses the examiner-supplied
    Windows password). Nothing is written back to the case; the plaintext is returned for this session only."""
    def _log(m):
        if log:
            log.write(m + "\n")
            log.flush()

    con = catalog.connect(case)
    if not con:
        raise RuntimeError("No file catalog yet — process the evidence first.")

    def rows(sql, args=()):
        return [dict(r) for r in con.execute(sql, args)]

    lds = rows("SELECT ev, node, path, name FROM files WHERE lower(name) IN ('login data','login data for account') "
               "AND size>0")
    local_states = rows("SELECT ev, node, path FROM files WHERE lower(name)='local state' AND size>0")
    protect = rows("SELECT ev, node, path FROM files WHERE lower(replace(path,'\\','/')) LIKE '%/microsoft/protect/%'")
    _log(f"[scan] Login Data files={len(lds)}, Local State files={len(local_states)}, Protect entries={len(protect)}")
    evc = {}

    def ev_of(eid):
        if eid not in evc:
            evc[eid] = case.evidence(eid)
        return evc[eid]

    out, tmp = [], Path(tempfile.mkdtemp(prefix="bcred_"))
    stats = {"profiles": 0, "decrypted": 0, "total": 0, "skipped": []}
    for ld in lds:
        parts = ld["path"].replace("\\", "/").split("/")
        udata = "/".join(parts[:-2]).lower()                           # ".../User Data"
        ls = next((x for x in local_states if _n(x["path"]) == udata + "/local state"), None)
        pl = _n(ld["path"]).split("/")
        user = pl[pl.index("users") + 1] if "users" in pl and pl.index("users") + 1 < len(pl) else None
        if not ls or not user:
            stats["skipped"].append(f"{ld['path']} (no Local State / user)")
            continue
        umks = [x for x in protect if f"/users/{user}/" in ("/" + _n(x["path"])) and "/protect/s-1-5-" in _n(x["path"])]
        sid = next((seg.split("/protect/")[1].split("/")[0] for x in umks
                    for seg in [_n(x["path"])] if seg.split("/protect/")[1].split("/")[0].startswith("s-1-5-")), None)
        _log(f"[match] {ld['path']} user={user} localstate={'yes' if ls else 'no'} masterkey_entries={len(umks)} sid={sid}")
        if not sid:
            stats["skipped"].append(f"{ld['path']} (no DPAPI Protect\\<SID> for {user})")
            continue
        prof = tmp / f"{user}_{parts[-2]}"
        mkd = prof / "protect"
        mkd.mkdir(parents=True, exist_ok=True)
        try:
            ld_local = fsview.materialize(case, ev_of(ld["ev"]), ld["node"])
            ls_local = fsview.materialize(case, ev_of(ls["ev"]), ls["node"])
        except Exception as e:  # noqa: BLE001
            stats["skipped"].append(f"{ld['path']} (extract failed: {e})")
            continue
        got = 0
        for x in umks:
            nm = _n(x["path"]).split("/")[-1]
            if "$" in nm or not (len(nm) == 36 and nm.count("-") == 4):
                continue
            try:
                (mkd / nm).write_bytes(Path(fsview.materialize(case, ev_of(x["ev"]), x["node"])).read_bytes())
                got += 1
            except Exception as e:  # noqa: BLE001
                _log(f"[warn] master key {nm}: {e}")
        if not got:
            stats["skipped"].append(f"{ld['path']} (no master key files)")
            continue
        outp = prof / "out.jsonl"
        _log(f"[run] {ld['path']} user={user} sid={sid} masterkeys={got}")
        res = subprocess.run([sys.executable, str(MODULES_DIR / "browserdecrypt.py"), "chromium",
                              "--login-data", str(ld_local), "--local-state", str(ls_local),
                              "--protect-dir", str(mkd), "--sid", sid, "--out", str(outp)],
                             capture_output=True, text=True, creationflags=NOWIN,
                             env={**_env(), "BROWSERDECRYPT_PW": password})
        if res.stdout.strip():
            _log(res.stdout.strip())
        if res.stderr.strip():
            _log("[stderr] " + res.stderr.strip())
        stats["profiles"] += 1
        if outp.exists():
            for line in open(outp, encoding="utf-8"):
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                d["browser"] = browser_of(ld["path"])
                d["source"] = ld["path"]
                d["ev"] = ld["ev"]
                out.append(d)
                stats["total"] += 1
                if d.get("password"):
                    stats["decrypted"] += 1
    con.close()
    return {"records": out, "stats": stats}


def _env():
    import os
    return dict(os.environ)


def summary(case) -> dict:
    stores = locate_stores(case)
    records = collect_records(case.store)
    by_browser: dict[str, dict] = {}
    for s in stores:
        b = by_browser.setdefault(s["browser"], {"browser": s["browser"], "stores": 0, "records": 0})
        b["stores"] += 1
    for r in records:
        b = by_browser.setdefault(r["browser"], {"browser": r["browser"], "stores": 0, "records": 0})
        b["records"] += 1
    return {"stores": stores, "records": records, "by_browser": sorted(by_browser.values(),
            key=lambda x: (-x["records"], -x["stores"], x["browser"])),
            "have_records": bool(records), "have_stores": bool(stores)}
