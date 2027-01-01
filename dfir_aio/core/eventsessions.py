"""Windows logon-session timeline from .evtx Security logs, and "who was logged in at time T" lookups.

Pure helpers used by the event-log and registry-artifact modules to cross-reference a timestamp (a USB
plug/remove, a power event) against the interactive logon sessions that were active at that moment.

Uses python-evtx (bundled under dfir_aio/vendor/python-evtx, or installed). Read-only.
"""
from __future__ import annotations

import datetime as dt
import re
import sys
from pathlib import Path

_VEND = Path(__file__).resolve().parent.parent / "vendor" / "python-evtx"
if _VEND.exists() and str(_VEND) not in sys.path:
    sys.path.insert(0, str(_VEND))

LOGON_TYPE = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock",
              "8": "NetworkCleartext", "9": "NewCredentials", "10": "RemoteInteractive (RDP)", "11": "CachedInteractive"}
PRESENT_TYPES = {"2", "7", "10", "11"}            # someone physically / remotely present
SYS_ACCT = {"system", "local service", "network service", "anonymous logon", "-", "", "dwm-1", "dwm-2",
            "umfd-0", "umfd-1", "font driver host"}


def have_evtx() -> bool:
    try:
        import Evtx.Evtx  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def _fields(x: str) -> dict:
    return {m.group(1): (m.group(2) or "").strip()
            for m in re.finditer(r"<Data\s+Name=['\"]([^'\"]+)['\"]\s*>(.*?)</Data>", x, re.S)}


def _attr(x, tag, attr):
    m = re.search(rf"<{tag}\b[^>]*\b{attr}=['\"]([^'\"]+)['\"]", x)
    return m.group(1) if m else ""


def _eid(x):
    m = re.search(r"<EventID[^>]*>(\d+)</EventID>", x)
    return m.group(1) if m else ""


def _parse_ts(s: str):
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    if s.endswith(" UTC"):
        s = s[:-4] + "+00:00"
    try:
        return dt.datetime.fromisoformat(s)
    except ValueError:
        try:
            return dt.datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
        except ValueError:
            return None


def _user(f):
    u = f.get("TargetUserName") or f.get("SubjectUserName") or ""
    dom = f.get("TargetDomainName") or f.get("SubjectDomainName") or ""
    return f"{dom}\\{u}" if dom and u else u


def build_sessions(evtx_paths) -> list[dict]:
    """Interactive/RDP logon sessions as intervals {user, type, start, end}. Open sessions have end=None."""
    import Evtx.Evtx as evtx
    rows = []     # (ts, kind, logon_id, user, type)
    for p in evtx_paths:
        name = Path(p).name.lower()
        if "security" not in name:
            continue
        try:
            with evtx.Evtx(str(p)) as log:
                for rec in log.records():
                    try:
                        x = rec.xml()
                    except Exception:  # noqa: BLE001
                        continue
                    eid = _eid(x)
                    if eid not in ("4624", "4634", "4647"):
                        continue
                    f = _fields(x)
                    ts = _parse_ts(_attr(x, "TimeCreated", "SystemTime"))
                    if not ts:
                        continue
                    lid = f.get("TargetLogonId") or ""
                    if eid == "4624":
                        if f.get("LogonType") in PRESENT_TYPES and _user(f).split("\\")[-1].lower() not in SYS_ACCT:
                            rows.append((ts, "on", lid, _user(f), LOGON_TYPE.get(f.get("LogonType", ""), "")))
                    else:
                        rows.append((ts, "off", lid, _user(f), ""))
        except Exception:  # noqa: BLE001
            continue
    rows.sort(key=lambda r: r[0])
    open_by_id, sessions = {}, []
    for ts, kind, lid, user, typ in rows:
        if kind == "on":
            open_by_id[lid] = {"user": user, "type": typ, "start": ts, "end": None}
            sessions.append(open_by_id[lid])
        elif lid in open_by_id:
            open_by_id.pop(lid)["end"] = ts
    return sessions


def user_at(sessions, ts) -> str:
    """Comma-separated users whose interactive session covered timestamp `ts` (datetime or ISO string)."""
    if isinstance(ts, str):
        ts = _parse_ts(ts)
    if not ts or not sessions:
        return ""
    who = []
    for s in sessions:
        if s["start"] <= ts and (s["end"] is None or ts <= s["end"]):
            if s["user"] not in who:
                who.append(s["user"])
    if not who:                       # fall back to the most recent logon before ts
        before = [s for s in sessions if s["start"] <= ts]
        if before:
            last = max(before, key=lambda s: s["start"])
            who = [last["user"] + " (last logged on)"]
    return ", ".join(who)
