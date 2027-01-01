"""Timestamp decoding: the timeglyph engine (Apache-2.0, SecurityRonin) when installed, with a small
built-in decoder as fallback. Adds column-level inference: decode several values from one column and
rank formats by how many give plausible, consistent instants."""
from __future__ import annotations

import datetime as dt
import functools
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import tools
from .config import IS_WINDOWS

NOWIN = 0x08000000 if IS_WINDOWS else 0

# SQLite expression for formats that map cleanly onto datetime(); {c} is the column
SQL_EXPR = {
    "unix": "datetime({c}, 'unixepoch')",
    "unix_float": "datetime({c}, 'unixepoch')",
    "unix_ms": "datetime({c}/1000, 'unixepoch')",
    "unix_us": "datetime({c}/1000000, 'unixepoch')",
    "prtime": "datetime({c}/1000000, 'unixepoch')",
    "unix_ns": "datetime({c}/1000000000, 'unixepoch')",
    "filetime": "datetime({c}/10000000 - 11644473600, 'unixepoch')",
    "webkit": "datetime({c}/1000000 - 11644473600, 'unixepoch')",
    "cocoa": "datetime({c} + 978307200, 'unixepoch')",
    "cocoa_float": "datetime({c} + 978307200, 'unixepoch')",
    "iostime": "datetime({c}/1000000000 + 978307200, 'unixepoch')",
    "hfsplus": "datetime({c} - 2082844800, 'unixepoch')",
    "postgres": "datetime({c}/1000000 + 946684800, 'unixepoch')",
    "dotnet_ticks": "datetime(({c} - 621355968000000000)/10000000, 'unixepoch')",
    "ole": "datetime(({c} - 25569) * 86400, 'unixepoch')",
    "sqlite_julian": "datetime({c})",
    "excel1904": "datetime(({c} - 24107) * 86400, 'unixepoch')",
    "gmsgid": "datetime(({c} >> 20)/1000, 'unixepoch')",
    "snowflake": "datetime((({c} >> 22) + 1288834974657)/1000, 'unixepoch')",
    "discord": "datetime((({c} >> 22) + 1420070400000)/1000, 'unixepoch')",
}

_BUILTIN = [  # (id, label, divisor, offset_seconds) : instant = v/div + offset
    ("unix", "Unix time (seconds)", 1, 0),
    ("unix_ms", "Unix time (milliseconds)", 1e3, 0),
    ("unix_us", "Unix time (microseconds)", 1e6, 0),
    ("unix_ns", "Unix time (nanoseconds)", 1e9, 0),
    ("filetime", "Windows FILETIME (100 ns since 1601)", 1e7, -11644473600),
    ("webkit", "Chrome / WebKit (µs since 1601)", 1e6, -11644473600),
    ("cocoa", "Cocoa / CFAbsoluteTime (s since 2001)", 1, 978307200),
    ("iostime", "Apple NSDate iOS 11+ (ns since 2001)", 1e9, 978307200),
    ("hfsplus", "Apple HFS+ (s since 1904)", 1, -2082844800),
    ("postgres", "PostgreSQL (µs since 2000)", 1e6, 946684800),
    ("dotnet_ticks", ".NET ticks (100 ns since 0001)", 1e7, -62135596800),
    ("ole", "OLE Automation date (days since 1899-12-30)", 1 / 86400, -2209161600),
]


def _exe() -> str | None:
    info = tools.resolve("timeglyph")
    return info["path"] if info["installed"] else None


def engine() -> str:
    return "timeglyph" if _exe() else "built-in"


def _builtin(value: str) -> list[dict]:
    try:
        v = float(value)
    except ValueError:
        return []
    out = []
    for fid, label, div, off in _BUILTIN:
        try:
            t = v / div + off
            if not -62135596800 < t < 253402300800:
                continue
            d = dt.datetime.fromtimestamp(t, dt.timezone.utc)
        except (OverflowError, OSError, ValueError):
            continue
        plausible = 631152000 <= t <= dt.datetime.now(dt.timezone.utc).timestamp() + 2 * 365 * 86400
        out.append({"format_id": fid, "label": label, "citation": "built-in decoder", "rendered": d.isoformat().replace("+00:00", "Z"),
                    "instant": int(t * 1e9), "score": 0.7 if plausible else 0.1, "sentinel": False, "assumptions": []})
    out.sort(key=lambda c: -c["score"])
    return out


@functools.lru_cache(maxsize=4096)
def identify(value: str, hint: str = "") -> tuple:
    value = str(value).strip()
    if not value or len(value) > 200:
        return tuple()
    exe = _exe()
    if exe:
        argv = [exe, "identify", "--json"]
        if hint:
            argv += ["--artifact", hint]
        argv.append(value)
        try:
            p = subprocess.run(argv, capture_output=True, timeout=15, creationflags=NOWIN, stdin=subprocess.DEVNULL)
            data = json.loads(p.stdout.decode("utf-8", "replace") or "[]")
            for c in data:
                c.pop("components", None)
                c["sql"] = SQL_EXPR.get(c.get("format_id"))
            return tuple(data)
        except (subprocess.SubprocessError, json.JSONDecodeError, OSError):
            pass
    data = _builtin(value)
    for c in data:
        c["sql"] = SQL_EXPR.get(c["format_id"])
    return tuple(data)


def _instant_s(c) -> float | None:
    try:
        return float(c.get("instant")) / 1e9
    except (TypeError, ValueError):
        return None


ID_FORMATS = {"snowflake", "discord", "gmsgid", "sony", "mastodon", "linkedin", "tiktok", "ksuid", "moto", "symantec"}
FAMILIES = {
    "apple": ({"cocoa", "cocoa_float", "iostime", "hfsplus", "unix", "unix_ms"},
              ("sms.db", "chat.db", "ios", "apple", "imessage", "knowledgec", ".sqlite", "z_", "zdate", "ztimestamp",
               "callhistory", "addressbook", "photos.sqlite", "safari", "notes", "healthdb", "biome", "mac")),
    "chrome": ({"webkit"}, ("chrome", "chromium", "edge", "brave", "opera", "history", "web data", "visit_time",
                            "last_visit", "cookies", "login data")),
    "firefox": ({"prtime"}, ("firefox", "places.sqlite", "moz_", "visit_date", "lastmodified", "dateadded")),
    "windows": ({"filetime", "ole"}, ("windows", "ntfs", "mft", "registry", "filetime", "lnk", "jumplist", "evtx", "sru", "esedb")),
    "android": ({"unix_ms", "unix"}, ("android", "mmssms", "contacts2", "calllog", "msgstore", "whatsapp", "telegram",
                                      "signal", "date_sent", "com.", "data/data")),
}


def _family_bonus(fid: str, context: str) -> int:
    ctx = context.lower()
    bonus = 0
    for fmts, words in FAMILIES.values():
        if fid in fmts and any(w in ctx for w in words):
            bonus = max(bonus, 2)
    if fid in ID_FORMATS and not any(w in ctx for w in ("_id", " id", "id ", "snowflake", "message_id", "msgid", "tweet")):
        bonus -= 2
    return bonus


def infer_column(values: list, hint: str = "", lo: float = 788918400.0, hi: float | None = None,
                 context: str = "") -> dict:
    """Rank formats for a column: a format scores by the share of samples it decodes into the plausible
    window (default 1995-01-01 .. now + 2 years), then by the engine's mean score."""
    hi = hi or dt.datetime.now(dt.timezone.utc).timestamp() + 2 * 365 * 86400
    vals = []
    for v in values:
        s = str(v).strip() if v is not None else ""
        if s and s.lower() not in ("null", "none") and s not in vals:
            vals.append(s)
        if len(vals) >= 24:
            break
    if not vals:
        return {"engine": engine(), "samples": 0, "formats": []}
    with ThreadPoolExecutor(max_workers=6) as ex:
        results = list(ex.map(lambda s: identify(s, hint), vals))
    agg: dict[str, dict] = {}
    for s, cands in zip(vals, results):
        for c in cands:
            if c.get("sentinel"):
                continue
            t = _instant_s(c)
            a = agg.setdefault(c["format_id"], {"format_id": c["format_id"], "label": c["label"], "citation": c.get("citation", ""),
                                                "sql": SQL_EXPR.get(c["format_id"]), "hits": 0, "score_sum": 0.0, "examples": [],
                                                "min": None, "max": None})
            if t is not None and lo <= t <= hi:
                a["hits"] += 1
                a["score_sum"] += float(c.get("score") or 0)
                a["min"] = t if a["min"] is None else min(a["min"], t)
                a["max"] = t if a["max"] is None else max(a["max"], t)
                if len(a["examples"]) < 4:
                    a["examples"].append({"value": s, "rendered": c.get("rendered")})
    ranked = [a for a in agg.values() if a["hits"]]
    for a in ranked:
        a["coverage"] = round(a["hits"] / len(vals), 3)
        a["mean_score"] = round(a["score_sum"] / a["hits"], 3)
        a["range"] = [dt.datetime.fromtimestamp(a["min"], dt.timezone.utc).isoformat()[:19].replace("T", " "),
                      dt.datetime.fromtimestamp(a["max"], dt.timezone.utc).isoformat()[:19].replace("T", " ")]
        del a["score_sum"], a["min"], a["max"]
    ctx = f"{hint} {context}"
    for a in ranked:
        a["context_bonus"] = _family_bonus(a["format_id"], ctx)
    ranked.sort(key=lambda a: (-a["coverage"], -a["context_bonus"], a["sql"] is None, -a["mean_score"]))
    return {"engine": engine(), "samples": len(vals), "formats": ranked[:8]}
