"""User activity from Windows event logs - LastActivityView-style curated timelines.

Reads the .evtx logs found in the file catalog (works on a disk image, a KAPE/triage folder or a mounted
volume), parses them with python-evtx (pure-Python, read-only) and produces three result sets:

  * activity.jsonl - a broad curated timeline (logons, account changes, services, process creation, RDP,
    USB, boots/shutdowns, time changes, audit-log clears).
  * logon.jsonl    - logons and logoffs with the user, timestamp, logon type and source.
  * power.jsonl    - power on / off / restart / power-loss events, each annotated with the user(s) who were
    logged in at that moment (worked out by tracking active logon sessions by Logon ID up to that time).

Writes those files for the importer. Investigative leads for the examiner, not conclusions.

    python useractivity_run.py --case <case root> --ev <id> --out <dir>
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
_VEND = ROOT / "dfir_aio" / "vendor" / "python-evtx"
if _VEND.exists() and str(_VEND) not in sys.path:
    sys.path.insert(0, str(_VEND))

from dfir_aio.core import catalog, fsview  # noqa: E402
from dfir_aio.core.case import Case  # noqa: E402

SECURITY = {
    "4624": "Logon", "4625": "Failed logon", "4634": "Logoff", "4647": "User-initiated logoff",
    "4648": "Logon with explicit credentials", "4672": "Special privileges assigned", "4720": "User account created",
    "4722": "User account enabled", "4725": "User account disabled", "4726": "User account deleted",
    "4728": "Member added to security group", "4732": "Member added to local group",
    "4740": "User account locked out", "4767": "User account unlocked", "4723": "Password change attempt",
    "4724": "Password reset", "1102": "Security audit log cleared", "4688": "Process created",
    "4778": "RDP session reconnected", "4779": "RDP session disconnected", "4800": "Workstation locked",
    "4801": "Workstation unlocked",
}
SYSTEM = {
    "6005": "Event log service started (boot)", "6006": "Event log service stopped (clean shutdown)",
    "6008": "Unexpected shutdown", "6013": "System uptime", "1074": "Shutdown / restart initiated",
    "1076": "Shutdown reason", "7045": "Service installed", "7034": "Service crashed",
    "7000": "Service failed to start", "109": "Kernel power - shutdown", "41": "Kernel power - unexpected power loss",
    "1": "System time changed", "12": "System started (kernel)", "13": "System shutting down (kernel)",
}
LOGON_TYPE = {"2": "Interactive", "3": "Network", "4": "Batch", "5": "Service", "7": "Unlock",
              "8": "NetworkCleartext", "9": "NewCredentials", "10": "RemoteInteractive (RDP)", "11": "CachedInteractive"}

# which events are power on/off and whether they turn the machine ON or OFF (for session reset)
POWER = {
    "6005": ("Power on (event log started)", "on"), "12": ("Power on (kernel)", "on"),
    "27": ("Boot", "on"), "6009": ("Boot", "on"),
    "6006": ("Power off (clean shutdown)", "off"), "6008": ("Unexpected shutdown", "off"),
    "13": ("Shutdown (kernel)", "off"), "1074": ("Shutdown / restart initiated", "off"),
    "41": ("Unexpected power loss", "off"), "109": ("Kernel power - shutdown", "off"),
}
SYS_ACCT = {"system", "local service", "network service", "anonymous logon", "-", "", "dwm-1", "dwm-2", "umfd-0", "umfd-1"}


def _fields(x: str) -> dict:
    d = {}
    for m in re.finditer(r"<Data\s+Name=['\"]([^'\"]+)['\"]\s*>(.*?)</Data>", x, re.S):
        d[m.group(1)] = (m.group(2) or "").strip()
    return d


def _attr(x, tag, attr):
    m = re.search(rf"<{tag}\b[^>]*\b{attr}=['\"]([^'\"]+)['\"]", x)
    return m.group(1) if m else ""


def _parse(x: str) -> dict | None:
    m = re.search(r"<EventID[^>]*>(\d+)</EventID>", x)
    if not m:
        return None
    return {"eid": m.group(1), "prov": _attr(x, "Provider", "Name"),
            "chan": (re.search(r"<Channel>([^<]*)</Channel>", x) or [None, ""])[1],
            "time": _attr(x, "TimeCreated", "SystemTime"),
            "computer": (re.search(r"<Computer>([^<]+)</Computer>", x) or [None, ""])[1], "f": _fields(x)}


def _user(f):
    u = f.get("TargetUserName") or f.get("SubjectUserName") or f.get("AccountName") or f.get("param1") or ""
    dom = f.get("TargetDomainName") or f.get("SubjectDomainName") or ""
    return f"{dom}\\{u}" if dom and u else u


def _curate(e: dict, src: str) -> dict | None:
    eid, prov, f = e["eid"], e["prov"], e["f"]
    activity = SECURITY.get(eid) or SYSTEM.get(eid)
    if not activity and "DriverFrameworks-UserMode" in prov and eid in ("2003", "2100", "2102", "1003", "2101"):
        activity = "USB device activity"
    if not activity and "TerminalServices" in prov and eid in ("1149", "21", "22", "23", "24", "25"):
        activity = {"1149": "RDP connection (pre-auth)", "21": "RDP logon", "22": "RDP shell start",
                    "23": "RDP logoff", "24": "RDP disconnect", "25": "RDP reconnect"}.get(eid, "RDP activity")
    if not activity:
        return None
    bits = []
    if eid in ("4624", "4625", "4634", "4648", "4778", "4779"):
        lt = LOGON_TYPE.get(f.get("LogonType", ""), f.get("LogonType", ""))
        if lt:
            bits.append(f"type {lt}")
        ip = f.get("IpAddress") or f.get("ClientAddress") or ""
        if ip and ip not in ("-", "::1", "127.0.0.1"):
            bits.append(f"from {ip}")
    if eid == "4688":
        bits.append(f.get("NewProcessName") or "")
    if eid == "7045":
        bits.append((f.get("ServiceName") or "") + (f" ({f.get('ImagePath')})" if f.get("ImagePath") else ""))
    return {"Time": e["time"], "Activity": activity, "User": _user(f), "Detail": " · ".join(b for b in bits if b),
            "Event ID": eid, "Log": e["chan"] or prov, "Computer": e["computer"], "Source log": src}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", required=True)
    ap.add_argument("--ev", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-records", type=int, default=600000)
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    case = Case(Path(a.case))
    ev = case.evidence(a.ev)
    con = catalog.connect(case)
    if not con:
        print("[useractivity] no file catalog; run the file listing first", flush=True)
        return 0
    logs = [dict(r) for r in con.execute(
        "SELECT ev, node, path, name FROM files WHERE ev=? AND deleted=0 AND lower(name) LIKE '%.evtx' "
        "ORDER BY path", (a.ev,)).fetchall()]
    con.close()
    print(f"[useractivity] {len(logs)} event log(s) found", flush=True)
    try:
        import Evtx.Evtx as evtx
    except Exception as e:  # noqa: BLE001
        print(f"[useractivity] python-evtx not available ({e}); install it (pip install python-evtx)", flush=True)
        return 0

    events = []          # every parsed event (dict from _parse) + source
    total = 0
    for lg in logs:
        try:
            lp = fsview.materialize(case, ev, lg["node"])
        except Exception as ex:  # noqa: BLE001
            print(f"[useractivity] cannot read {lg['path']}: {ex}", flush=True)
            continue
        kept = 0
        try:
            with evtx.Evtx(str(lp)) as log:
                for rec in log.records():
                    if total >= a.max_records:
                        break
                    total += 1
                    try:
                        x = rec.xml()
                    except Exception:  # noqa: BLE001
                        continue
                    e = _parse(x)
                    if e:
                        e["src"] = lg["path"]
                        events.append(e)
                        kept += 1
        except Exception as ex:  # noqa: BLE001
            print(f"[useractivity] {lg['path']}: {ex}", flush=True)
        if kept:
            print(f"[useractivity] {kept} event(s) from {lg['name']}", flush=True)

    events.sort(key=lambda e: e.get("time") or "")

    activity, logon, power = [], [], []
    active = {}           # LogonId -> {user, time, type}  (interactive/RDP sessions currently logged in)

    for e in events:
        eid, f = e["eid"], e["f"]
        cur = _curate(e, e["src"])
        if cur:
            activity.append(cur)
        # ---- logon / logoff tracking
        if eid in ("4624", "4625", "4634", "4647", "4648", "4778", "4779", "4800", "4801"):
            lt = LOGON_TYPE.get(f.get("LogonType", ""), f.get("LogonType", ""))
            ip = f.get("IpAddress") or f.get("ClientAddress") or ""
            user = _user(f)
            kind = {"4624": "Logon", "4625": "Failed logon", "4634": "Logoff", "4647": "User-initiated logoff",
                    "4648": "Logon with explicit credentials", "4778": "RDP reconnect", "4779": "RDP disconnect",
                    "4800": "Workstation locked", "4801": "Workstation unlocked"}.get(eid, eid)
            logon.append({"Time": e["time"], "Event": kind, "User": user, "Logon type": lt,
                          "Source": ip if ip not in ("-", "::1", "127.0.0.1", "") else (f.get("WorkstationName") or ""),
                          "Logon ID": f.get("TargetLogonId") or f.get("SubjectLogonId") or "", "Event ID": eid,
                          "Computer": e["computer"], "Source log": e["src"]})
            lid = f.get("TargetLogonId") or ""
            if eid == "4624" and user and user.split("\\")[-1].lower() not in SYS_ACCT and f.get("LogonType") in \
                    ("2", "7", "10", "11"):          # interactive / unlock / RDP sessions = someone present
                active[lid] = {"user": user, "time": e["time"], "type": lt}
            elif eid in ("4634", "4647") and lid in active:
                active.pop(lid, None)
        # ---- power on / off
        if eid in POWER or (e["prov"].startswith("Microsoft-Windows-Kernel-General") and eid in ("12", "13")) or \
                (e["prov"].startswith("Microsoft-Windows-Kernel-Power") and eid in ("41", "42", "109")):
            label, state = POWER.get(eid, ("Power event", "off"))
            who = sorted({v["user"] for v in active.values()})
            initiator = _user(f) if eid == "1074" else ""
            power.append({"Time": e["time"], "Power event": label,
                          "Logged-in user(s)": ", ".join(who), "Initiated by": initiator,
                          "Detail": (f.get("param5") or "") if eid == "1074" else (f.get("Reason") or ""),
                          "Event ID": eid, "Computer": e["computer"], "Source log": e["src"]})
            if state == "off":
                active.clear()

    for name, rows in (("activity.jsonl", activity), ("logon.jsonl", logon), ("power.jsonl", power)):
        with open(out / name, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"[useractivity] {len(activity)} activity, {len(logon)} logon/logoff, {len(power)} power event(s) "
          f"from {total} records", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
