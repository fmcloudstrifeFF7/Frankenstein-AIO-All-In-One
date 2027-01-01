"""Deep plist decoding: NSKeyedArchiver archives are resolved to plain objects and every blob (bytes holding a
binary/XML plist, an NSKeyedArchiver archive or JSON) is decoded recursively - the values that plist editors only
show as <data> (e.g. the Meta AI username in com.stellaapp.fxlinkedaccountsstore.plist)."""
from __future__ import annotations

import datetime as dt
import json
import plistlib

MAC_EPOCH = 978307200


def unarchive(p: dict):
    objs = p.get("$objects") or []
    memo: dict = {}

    def obj(i, depth=0):
        if i in memo:
            return memo[i]
        if depth > 60 or i >= len(objs):
            return None
        o = objs[i]
        memo[i] = None                      # cycle guard
        r = conv(o, depth)
        memo[i] = r
        return r

    def ref(x, depth):
        return obj(x.data, depth + 1) if isinstance(x, plistlib.UID) else conv(x, depth + 1)

    def conv(o, depth):
        if o == "$null":
            return None
        if isinstance(o, dict):
            if "NS.keys" in o and "NS.objects" in o:
                return {str(ref(k, depth)): ref(v, depth) for k, v in zip(o["NS.keys"], o["NS.objects"])}
            if "NS.objects" in o:
                return [ref(v, depth) for v in o["NS.objects"]]
            if "NS.string" in o:
                return o["NS.string"]
            if "NS.bytes" in o or "NS.data" in o:
                return o.get("NS.bytes") or o.get("NS.data")
            if "NS.time" in o:
                return mac_time(o["NS.time"])
            out = {}
            for k, v in o.items():
                if k == "$class":
                    try:
                        out["$class"] = (objs[v.data].get("$classname") if isinstance(v, plistlib.UID) else None)
                    except Exception:  # noqa: BLE001
                        pass
                    continue
                out[k] = ref(v, depth)
            return out
        if isinstance(o, list):
            return [ref(v, depth) for v in o]
        return o
    top = p.get("$top") or {}
    root = {k: (obj(v.data) if isinstance(v, plistlib.UID) else v) for k, v in top.items()}
    return root.get("root", root) if len(root) == 1 else root


def mac_time(v):
    try:
        return dt.datetime.fromtimestamp(float(v) + MAC_EPOCH, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f UTC")
    except Exception:  # noqa: BLE001
        return v


def decode_blob(b: bytes, depth=0):
    """bytes -> decoded structure (binary/XML plist, NSKeyedArchiver, JSON) or None."""
    if depth > 6 or not isinstance(b, (bytes, bytearray)) or len(b) < 8:
        return None
    s = bytes(b).lstrip()
    if s.startswith(b"bplist") or s.startswith(b"<?xml") or s.startswith(b"<plist"):
        try:
            d = plistlib.loads(s)
        except Exception:  # noqa: BLE001
            return None
        if isinstance(d, dict) and d.get("$archiver") == "NSKeyedArchiver":
            d = unarchive(d)
        return deep(d, depth + 1)
    if s[:1] in (b"{", b"["):
        try:
            return deep(json.loads(s.decode("utf-8")), depth + 1)
        except Exception:  # noqa: BLE001
            return None
    return None


def deep(x, depth=0):
    if isinstance(x, dict):
        if x.get("$archiver") == "NSKeyedArchiver":
            x = unarchive(x)
            if not isinstance(x, dict):
                return deep(x, depth + 1)
        return {str(k): deep(v, depth) for k, v in x.items()}
    if isinstance(x, list):
        return [deep(v, depth) for v in x]
    if isinstance(x, (bytes, bytearray)):
        d = decode_blob(x, depth)
        return d if d is not None else {"$bytes": len(x), "$hex": bytes(x[:64]).hex()}
    if isinstance(x, str) and x[:1] in ("{", "[") and len(x) > 2:
        try:
            return deep(json.loads(x), depth + 1)
        except ValueError:
            return x
    if isinstance(x, (dt.datetime, dt.date)):
        return x.isoformat()
    if isinstance(x, plistlib.UID):
        return f"UID({x.data})"
    return x


