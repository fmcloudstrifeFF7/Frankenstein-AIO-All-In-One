"""Meta AI app / Ray-Ban Meta glasses parser (com.facebook.stellaapp on iOS, com.facebook.stella on Android).

Based on the research "Meta Glasses & Meta AI App Forensics, Part 3" (F. Mazzola, K. Rogers):

iOS   Library/Caches/Logs/MetaAI-log-*.txt ............ prompts spoken to the glasses (SLVPostTitle lines)
      Library/Preferences/com.stellaapp.fxlinkedaccountsstore.plist .. Meta AI username + e-mail, in an
                                                         NSKeyedArchiver blob inside the plist
      *Namespace(rawNameSpace__com.meta.mwa.glasses.userSettingsStore_).plist .. case serial + case version
      *Namespace(rawNameSpace__com.meta.mwa.dmcsynclog_).plist ........... glasses firmware, last sync
      <serial>-Namespace(rawNameSpace__com.meta.mwa.derivedskuinfo_).plist  glasses model, frame, lens
Android data/data/com.facebook.stella/databases/StellaDatabase ...... capture (device_serial, pairing_id),
                                                         user_profile (user/social names and IDs)
      cache/graphql_response_cache/companion-ar/* ...... questions and Meta AI answers
      app_analytics/fflogger/FFLogger.sql .............. wearable_device JSON (serial, BT address, model)

Every blob (bytes holding a binary plist, NSKeyedArchiver archive or JSON) is decoded recursively, so values
that plist editors show only as <data> are found too. Output: <out>/tables/*.jsonl + manifest.json.
"""
from __future__ import annotations

import datetime as dt
import json
import plistlib
import re
import sqlite3
import sys
from pathlib import Path

from common import Progress, base_parser, entries, materialize

MAC_EPOCH = 978307200
NS_RE = re.compile(r"Namespace\(rawNameSpace_+(com\.meta\.mwa\.[\w.]+?)_*\)", re.I)
PROMPT_RE = re.compile(r'SilverstoneModels\.SLVPostTitle\(text:\s*Optional\("(?P<p>.*?)"\),\s*mediaItems:')
LOGTS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
ACCOUNT_KEYS = {"username", "obfuscated_account_id", "account_type", "instagram_account_id", "link_status",
                "profile_picture_url", "account_id", "user_name", "fbid"}


def want(path: str) -> str | None:
    p = path.replace("\\", "/")
    low = p.lower()
    name = low.rsplit("/", 1)[-1]
    if re.match(r"metaai-log-.*\.txt$", name):
        return "ios_log"
    if "fxlinkedaccountsstore" in name:
        return "ios_accounts"
    if "rawnamespace" in name and "com.meta.mwa" in name and name.endswith(".plist"):
        return "ios_namespace"
    if "com.facebook.stella" in low and not low.startswith("com.facebook.stellaapp"):
        if name in ("stelladatabase", "stelladatabase.db", "interaction_log.db", "workout_cache.db") and "/databases/" in low:
            return "android_db"
        if "/graphql_response_cache/companion-ar/" in low:
            return "android_cache"
        if name == "fflogger.sql" or "/app_analytics/fflogger/" in low:
            return "android_fflogger"
        if "/shared_prefs/" in low and name.endswith(".xml"):
            return "android_prefs"
    if "com.facebook.stellaapp" in low and "/library/preferences/" in low and name.endswith(".plist"):
        return "ios_prefs"
    return None


from dfir_aio.core.plistdeep import decode_blob, deep, mac_time, unarchive  # noqa: E402,F401


def walk(x, path=""):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from walk(v, f"{path}.{k}" if path else str(k))
        yield path, x
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from walk(v, f"{path}[{i}]")
    else:
        yield path, x


def scalar(v):
    if isinstance(v, float) and 1e9 < v < 4e9:
        return f"{v} ({dt.datetime.fromtimestamp(v, dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')})"
    if isinstance(v, int) and 1e12 < v < 4e12:
        return f"{v} ({dt.datetime.fromtimestamp(v / 1000, dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')})"
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, default=str)[:4000]
    return v


def unix_iso(v):
    try:
        v = float(v)
        if v > 1e12:
            v /= 1000
        if 1e9 < v < 4e9:
            return dt.datetime.fromtimestamp(v, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + " UTC"
    except (TypeError, ValueError):
        pass
    return ""


# ------------------------------------------------------------------------------ collectors
class Out:
    def __init__(self):
        self.t: dict = {}
        self.ids: list = []

    def add(self, table, row):
        self.t.setdefault(table, []).append(row)

    def ident(self, label, value, source, how):
        v = str(value or "").strip()
        if v and v.lower() not in ("none", "nil", "null", "0", "") and \
                not any(i["Identifier"] == label and i["Value"] == v for i in self.ids):
            self.ids.append({"Identifier": label, "Value": v, "Found in": how, "Source": source})


def ios_accounts(path, local, out: Out):
    raw = plistlib.loads(Path(local).read_bytes())
    d = deep(raw)
    stamps = {k: v for k, v in (d.items() if isinstance(d, dict) else []) if not isinstance(v, (dict, list))}
    found = 0
    for kp, node in walk(d):
        if not isinstance(node, dict):
            continue
        keys = {k.lower(): k for k in node}
        if not (set(keys) & ACCOUNT_KEYS) or not any(k in keys for k in ("username", "name", "user_name")):
            continue
        g = lambda *n: next((node[keys[x]] for x in n if x in keys and node[keys[x]] not in (None, "")), "")
        row = {"Store timestamp": next((unix_iso(v) or v for k, v in stamps.items() if re.search(r"time|date", k, re.I)), ""),
               "Account ID": g("account_id", "fbid", "id"), "Obfuscated account ID": g("obfuscated_account_id"),
               "Instagram account ID": g("instagram_account_id"), "Account type": g("account_type"),
               "Username": g("username", "user_name"), "Name": g("name"), "Link status": g("link_status"),
               "Version ID": g("version_id"), "Profile picture URL": g("profile_picture_url"),
               "Blob path": kp, "Platform": "iOS", "Source": path}
        out.add("Meta AI linked accounts", row)
        found += 1
        u, n = str(row["Username"]), str(row["Name"])
        for val in {u, n}:
            if val:
                out.ident("Meta AI account e-mail" if EMAIL_RE.fullmatch(val) else "Meta AI username", val, path,
                          "fxlinkedaccountsstore (decoded blob)")
        if row["Account ID"]:
            out.ident("Meta account ID", row["Account ID"], path, "fxlinkedaccountsstore (decoded blob)")
    # every readable value of the store, so nothing hides in an undecoded blob
    for kp, v in walk(d):
        if isinstance(v, (str, int, float)) and not isinstance(v, bool) and str(v).strip() and "$hex" not in kp:
            out.add("Meta AI linked accounts store (all values)", {"Key path": kp, "Value": scalar(v), "Source": path})
    if not found:   # unknown layout: at least surface the e-mails
        for kp, v in walk(d):
            if isinstance(v, str) and EMAIL_RE.search(v):
                out.ident("Meta AI account e-mail", EMAIL_RE.search(v).group(0), path, f"fxlinkedaccountsstore {kp}")


def ios_namespace(path, local, out: Out):
    d = deep(plistlib.loads(Path(local).read_bytes()))
    if not isinstance(d, dict):
        return
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    m = NS_RE.search(name)
    ns = (m.group(1) if m else "").lower()
    owner = name.split("-Namespace(", 1)[0] if "-Namespace(" in name else ""
    vals = {str(k).rsplit(")-", 1)[-1]: v for k, v in d.items()}
    nice = {"com.meta.mwa.glasses.usersettingsstore": "Meta glasses case settings",
            "com.meta.mwa.glasses.usersettingstore": "Meta glasses case settings",
            "com.meta.mwa.dmcsynclog": "Meta glasses device sync log",
            "com.meta.mwa.derivedskuinfo": "Meta glasses derived SKU info"}.get(ns, "Meta glasses settings (other namespaces)")
    for k, v in vals.items():
        out.add(nice, {"Glasses ID / serial": owner, "Namespace": ns, "Setting": k, "Value": scalar(v),
                       "Time (UTC)": unix_iso(v) if re.search(r"time|date", k, re.I) else "", "Source": path})
    if "derivedskuinfo" in ns:
        out.ident("Glasses serial number", owner, path, "derivedskuinfo plist (file name)")
        out.ident("Glasses model", vals.get("frameTypeDisplayName") or vals.get("frameStyle"), path, "derivedskuinfo")
        fr = " / ".join(str(x) for x in (vals.get("frameColorDisplayName"), vals.get("lensColorDisplayName")) if x)
        out.ident("Frame / lens", fr, path, "derivedskuinfo")
    elif "usersettingsstore" in ns or "usersettingstore" in ns:
        out.ident("Glasses device ID", owner, path, "userSettingsStore plist (file name)")
        out.ident("Case serial number", vals.get("caseSerial"), path, "userSettingsStore caseSerial")
        out.ident("Case software version", vals.get("caseVersion"), path, "userSettingsStore caseVersion")
    elif "dmcsynclog" in ns:
        out.ident("Glasses device ID", owner, path, "dmcsynclog plist (file name)")
        out.ident("Glasses firmware version", vals.get("lastSyncFirmware"), path, "dmcsynclog lastSyncFirmware")
        out.ident("Meta AI app version (last sync)", vals.get("lastSyncAppVersion"), path, "dmcsynclog lastSyncAppVersion")
        out.ident("Glasses last sync", unix_iso(vals.get("lastSyncTime")), path, "dmcsynclog lastSyncTime")
    for k, v in vals.items():      # serial-looking settings in other namespaces
        if nice != "Meta glasses settings (other namespaces)":
            break
        if re.search(r"serial", k, re.I) and isinstance(v, str):
            out.ident(f"Serial ({k})", v, path, ns)


def ios_prefs(path, local, out: Out):
    try:
        d = deep(plistlib.loads(Path(local).read_bytes()))
    except Exception:  # noqa: BLE001
        return
    for kp, v in walk(d):
        if isinstance(v, str) and (EMAIL_RE.fullmatch(v.strip()) or re.search(r"(user_?name|email|account|serial|device_?id)",
                                                                              kp.rsplit(".", 1)[-1], re.I)):
            out.add("Meta AI app preferences (identifiers)", {"Key path": kp, "Value": v[:1000], "Source": path})


def ios_log(path, local, out: Out, mtime):
    n = 0
    with open(local, "r", encoding="utf-8", errors="replace") as f:
        for ln, line in enumerate(f, 1):
            m = PROMPT_RE.search(line)
            if not m:
                continue
            p = m.group("p").replace("\\'", "'").replace('\\"', '"')
            ts = LOGTS_RE.match(line)
            out.add("Meta AI chat - prompts to glasses (iOS logs)", {
                "Log line time": ts.group(1) if ts else "", "Conversation": "Meta AI (glasses)", "Direction": "Sent",
                "Sender": "User", "Message": p, "Line": ln, "Log file": path.rsplit("/", 1)[-1],
                "Log file modified (UTC)": unix_iso(mtime),
                "Note": "Time of the log line; per the research it is not necessarily when the question was asked",
                "Source": path})
            n += 1
    return n


def _varint(b, i):
    shift = val = 0
    while i < len(b) and shift < 35:
        c = b[i]
        val |= (c & 0x7F) << shift
        i += 1
        if not c & 0x80:
            return val, i
        shift += 7
    return None, i


ROLE_RE = re.compile(rb"(?<![A-Za-z])(USER|ASSISTANT)(?![A-Za-z])")
FIELD_RE = re.compile(rb"(snippets|markdown|text)")


def android_cache(path, local, out: Out, mtime):
    b = Path(local).read_bytes()
    if b"USER" not in b and b"ASSISTANT" not in b:
        return 0
    n, seen = 0, set()
    for m in ROLE_RE.finditer(b):
        role = m.group(1).decode()
        win = b[m.end(): m.end() + 400]
        for f in FIELD_RE.finditer(win):
            j = m.end() + f.end()
            ln, k = _varint(b, j)
            if not ln or ln > 20000:
                continue
            txt = b[k:k + ln].decode("utf-8", "ignore").strip()
            if len(txt) < 2 or sum(ch.isprintable() for ch in txt) < 0.9 * len(txt):
                continue
            if (role, txt) in seen:
                break
            seen.add((role, txt))
            out.add("Meta AI chat - companion-AR cache (Android)", {
                "Cache file modified": unix_iso(mtime), "Conversation": path.rsplit("/", 1)[-1][:60],
                "Direction": "Sent" if role == "USER" else "Received",
                "Sender": "User" if role == "USER" else "Meta AI", "Message": txt, "Offset": m.start(),
                "Note": "File time, not the time of the question (per the research)", "Source": path})
            n += 1
            break
    return n


def android_db(path, local, out: Out):
    con = sqlite3.connect(f"file:{Path(local).as_posix()}?mode=ro", uri=True)
    con.text_factory = lambda x: x.decode("utf-8", "replace")
    dbname = path.replace("\\", "/").rsplit("/", 1)[-1]
    try:
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' "
                                            "AND name NOT LIKE 'android_metadata' AND name NOT LIKE 'room_master%'")]
        for t in tables:
            try:
                cur = con.execute(f'SELECT * FROM "{t}" LIMIT 20000')
            except sqlite3.Error:
                continue
            cols = [c[0] for c in cur.description]
            for r in cur:
                row = {}
                for c, v in zip(cols, r):
                    if isinstance(v, bytes):
                        d = decode_blob(v)
                        row[c] = json.dumps(d, default=str, ensure_ascii=False)[:4000] if d is not None else v[:100].hex()
                    else:
                        row[c] = v
                    if isinstance(v, (int, float)) and re.search(r"(timestamp|_ms$|time$|_at$|date)", c, re.I) and unix_iso(v):
                        row[c + " (UTC)"] = unix_iso(v)
                row["Source"] = path
                out.add(f"Meta AI {dbname}: {t}", row)
                low = {c.lower(): v for c, v in zip(cols, r)}
                if t.lower() == "capture":
                    out.ident("Glasses serial number", low.get("device_serial"), path, "StellaDatabase capture.device_serial")
                    out.ident("Glasses device ID", low.get("device_id"), path, "StellaDatabase capture.device_id")
                    out.ident("Glasses Bluetooth address (pairing ID)", low.get("pairing_id"), path, "StellaDatabase capture.pairing_id")
                if t.lower() == "user_profile":
                    out.ident("Meta user ID", low.get("user_id"), path, "StellaDatabase user_profile.user_id")
                    out.ident("Meta AI user name", low.get("user_name"), path, "StellaDatabase user_profile.user_name")
                    out.ident("Social profile user name", low.get("social_profile_user_name"), path,
                              "StellaDatabase user_profile.social_profile_user_name")
                    out.ident("Social profile ID", low.get("social_profile_id"), path, "StellaDatabase user_profile.social_profile_id")
                    out.ident("Imported user name", low.get("imported_username"), path, "StellaDatabase user_profile.imported_username")
                    out.ident("Imported data source", low.get("imported_data_source"), path,
                              "StellaDatabase user_profile.imported_data_source")
    finally:
        con.close()


WEAR_RE = re.compile(rb'"wearable_device"\s*:\s*(\{[^{}]{0,4000}\})')


def android_fflogger(path, local, out: Out):
    b = Path(local).read_bytes()
    seen = set()
    for m in WEAR_RE.finditer(b):
        try:
            d = json.loads(m.group(1).decode("utf-8", "replace"))
        except ValueError:
            continue
        key = json.dumps(d, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        out.add("Meta glasses wearable device (FFLogger)", {**{k: scalar(v) for k, v in d.items()}, "Offset": m.start(),
                                                            "Source": path})
        out.ident("Glasses serial number", d.get("wearable_device_serial_number"), path, "FFLogger wearable_device")
        out.ident("Glasses Bluetooth address (pairing ID)", d.get("device_id"), path, "FFLogger wearable_device.device_id")
        out.ident("Glasses model", d.get("device_model"), path, "FFLogger wearable_device.device_model")
        out.ident("Glasses hardware type", d.get("device_hw_type"), path, "FFLogger wearable_device.device_hw_type")
        for k, v in d.items():
            if re.search(r"(firmware|version)", k, re.I):
                out.ident(f"Glasses {k.replace('_', ' ')}", v, path, "FFLogger wearable_device")


def android_prefs(path, local, out: Out):
    b = Path(local).read_bytes()[:2_000_000]
    for m in re.finditer(rb'<(string|long|int)\s+name="([^"]+)"(?:\s+value="([^"]*)")?\s*/?>(?:([^<]{0,2000})</string>)?', b):
        name = m.group(2).decode("utf-8", "replace")
        val = (m.group(3) or m.group(4) or b"").decode("utf-8", "replace")
        if re.search(r"(user_?name|email|account|serial|device_?id|user_?id|fbid|firmware)", name, re.I) and val:
            out.add("Meta AI app preferences (identifiers)", {"Key path": name, "Value": val[:1000], "Source": path})


def main():
    ap = base_parser("Meta AI / Ray-Ban Meta parser")
    ap.add_argument("--cache", required=True)
    a = ap.parse_args()
    out_dir = Path(a.out)
    (out_dir / "tables").mkdir(parents=True, exist_ok=True)
    out = Out()
    prog = Progress("meta ai")
    hits = {}
    for e in entries(a):
        prog.tick()
        kind = want(e.path)
        if not kind:
            continue
        hits[kind] = hits.get(kind, 0) + 1
        try:
            local = materialize(e, Path(a.cache))
            if kind == "ios_log":
                ios_log(e.path, local, out, e.mtime)
            elif kind == "ios_accounts":
                ios_accounts(e.path, local, out)
            elif kind == "ios_namespace":
                ios_namespace(e.path, local, out)
            elif kind == "ios_prefs":
                ios_prefs(e.path, local, out)
            elif kind == "android_db":
                with open(local, "rb") as fh:
                    if fh.read(16) == b"SQLite format 3\x00":
                        android_db(e.path, local, out)
            elif kind == "android_cache":
                android_cache(e.path, local, out, e.mtime)
            elif kind == "android_fflogger":
                android_fflogger(e.path, local, out)
            elif kind == "android_prefs":
                android_prefs(e.path, local, out)
        except Exception as ex:  # noqa: BLE001
            print(f"[warn] {e.path}: {ex}", flush=True)
    prog.done(json.dumps(hits))
    if out.ids:
        out.t["Meta glasses and Meta AI identifiers"] = out.ids
    manifest = []
    for i, (name, rows) in enumerate(out.t.items()):
        fn = f"t{i:02d}.jsonl"
        with open(out_dir / "tables" / fn, "w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
        manifest.append({"name": name, "file": fn, "rows": len(rows)})
        print(f"  {len(rows):>6}  {name}", flush=True)
    (out_dir / "manifest.json").write_text(json.dumps({"tables": manifest, "files": hits}, indent=1), "utf-8")
    if not manifest:
        print("No Meta AI / Meta glasses data found in this evidence.", flush=True)


if __name__ == "__main__":
    sys.exit(main())
