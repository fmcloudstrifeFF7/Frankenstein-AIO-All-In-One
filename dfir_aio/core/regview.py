"""Read-only Windows registry hive viewer (python-registry, Apache-2.0): key tree, values, last-written times."""
from __future__ import annotations

import datetime as dt
from functools import lru_cache
from pathlib import Path


def _registry():
    try:
        from Registry import Registry
        return Registry
    except ImportError as e:
        raise RuntimeError("The registry viewer needs the python-registry package (installed with DFIR-AIO 1.3).") from e


@lru_cache(maxsize=8)
def _open(path: str, mtime: float):
    return _registry().Registry(path)


def _fmt(v):
    try:
        t, val = v.value_type_str(), v.value()
    except Exception as e:  # noqa: BLE001
        return "?", f"<unreadable: {e}>", ""
    if isinstance(val, bytes):
        hexs = val[:512].hex(" ")
        txt = ""
        s = val[: len(val) - len(val) % 2].decode("utf-16-le", "ignore").split("\x00")[0]
        if len(s) >= 2 and all(c.isprintable() for c in s):
            txt = s[:300]
        return t, hexs + (" …" if len(val) > 512 else ""), txt or f"{len(val)} bytes"
    if isinstance(val, list):
        return t, "\n".join(map(str, val))[:4000], ""
    if t in ("RegDWord", "RegQWord") and isinstance(val, int):
        extra = f"0x{val:x}"
        if t == "RegQWord" and 116444736000000000 < val < 160000000000000000:
            extra += "  (" + (dt.datetime(1601, 1, 1) + dt.timedelta(microseconds=val // 10)).strftime("%Y-%m-%d %H:%M:%S UTC") + ")"
        elif 946684800 < val < 2000000000:
            extra += "  (" + dt.datetime.utcfromtimestamp(val).strftime("%Y-%m-%d %H:%M:%S UTC") + " if a Unix time)"
        return t, str(val), extra
    return t, str(val)[:4000], ""


def key(path: Path, key_path: str = "") -> dict:
    reg = _open(str(path), path.stat().st_mtime)
    k = reg.root() if not key_path else reg.open(key_path)
    subs = []
    for s in k.subkeys():
        try:
            subs.append({"name": s.name(), "path": (key_path + "\\" if key_path else "") + s.name(),
                         "ts": s.timestamp().strftime("%Y-%m-%d %H:%M:%S"), "subkeys": s.subkeys_number(),
                         "values": s.values_number()})
        except Exception:  # noqa: BLE001
            continue
    vals = []
    for v in k.values():
        t, data, extra = _fmt(v)
        vals.append({"name": v.name() or "(default)", "type": t, "data": data, "extra": extra})
    return {"hive": reg.hive_name() if hasattr(reg, "hive_name") else "", "root": reg.root().name(), "path": key_path,
            "ts": k.timestamp().strftime("%Y-%m-%d %H:%M:%S"), "subkeys": sorted(subs, key=lambda x: x["name"].lower()),
            "values": vals}


def search(path: Path, q: str, limit=300) -> list[dict]:
    reg = _open(str(path), path.stat().st_mtime)
    ql, out = q.lower(), []

    def walk(k, kp):
        if len(out) >= limit:
            return
        if ql in k.name().lower():
            out.append({"path": kp, "match": "key", "name": k.name()})
        for v in k.values():
            try:
                nm, val = v.name(), v.value()
            except Exception:  # noqa: BLE001
                continue
            sv = val.decode("utf-16-le", "ignore") if isinstance(val, bytes) else str(val)
            if ql in (nm or "").lower() or ql in sv.lower():
                out.append({"path": kp, "match": "value", "name": nm or "(default)", "data": sv[:200]})
                if len(out) >= limit:
                    return
        for s in k.subkeys():
            walk(s, (kp + "\\" if kp else "") + s.name())
    walk(reg.root(), "")
    return out
