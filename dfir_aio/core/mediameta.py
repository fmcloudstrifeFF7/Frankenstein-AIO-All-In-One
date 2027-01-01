"""Media metadata: EXIF / GPS for images (Pillow), QuickTime/MP4 atoms for video, without external tools."""
from __future__ import annotations

import datetime as dt
import os
import re
import struct
from pathlib import Path

MAC_EPOCH = 2082844800          # seconds between 1904-01-01 and 1970-01-01


def _ratio(v):
    try:
        return float(v)
    except (TypeError, ValueError, ZeroDivisionError):
        try:
            return v[0] / v[1]
        except Exception:
            return None


def _dms(vals, ref):
    try:
        d, m, s = (_ratio(x) for x in vals)
        v = d + m / 60 + s / 3600
        return -v if ref in ("S", "W") else v
    except Exception:
        return None


def image_meta(path: Path) -> dict:
    out: dict = {}
    try:
        from PIL import ExifTags, Image
    except ImportError:
        return {"error": "Pillow is not installed"}
    try:
        try:
            import pillow_heif
            pillow_heif.register_heif_opener()
        except Exception:
            pass
        with Image.open(path) as im:
            out["Format"] = im.format
            out["Dimensions"] = f"{im.width} × {im.height}"
            out["Color mode"] = im.mode
            exif = im.getexif()
            if not exif:
                return out
            tags = {ExifTags.TAGS.get(k, str(k)): v for k, v in exif.items()}
            try:
                sub = exif.get_ifd(0x8769)          # Exif IFD
                tags.update({ExifTags.TAGS.get(k, str(k)): v for k, v in sub.items()})
            except Exception:
                pass
            keep = ["Make", "Model", "LensModel", "Software", "DateTimeOriginal", "DateTimeDigitized", "DateTime",
                    "OffsetTimeOriginal", "Orientation", "ExposureTime", "FNumber", "ISOSpeedRatings",
                    "FocalLength", "Flash", "ImageUniqueID", "BodySerialNumber", "Artist", "Copyright",
                    "ImageDescription", "UserComment", "HostComputer"]
            for k in keep:
                v = tags.get(k)
                if v not in (None, "", b""):
                    if isinstance(v, bytes):
                        v = v.decode("utf-8", "replace").strip("\x00 ")
                    out[k] = str(v)
            try:
                g = exif.get_ifd(0x8825)            # GPS IFD
                if g:
                    G = {ExifTags.GPSTAGS.get(k, k): v for k, v in g.items()}
                    lat = _dms(G.get("GPSLatitude"), G.get("GPSLatitudeRef"))
                    lon = _dms(G.get("GPSLongitude"), G.get("GPSLongitudeRef"))
                    if lat is not None and lon is not None:
                        out["GPS latitude"] = round(lat, 7)
                        out["GPS longitude"] = round(lon, 7)
                    if G.get("GPSAltitude") is not None:
                        out["GPS altitude (m)"] = round(_ratio(G["GPSAltitude"]) or 0, 1)
                    if G.get("GPSDateStamp"):
                        ts = G.get("GPSTimeStamp")
                        hms = ":".join(f"{int(_ratio(x) or 0):02d}" for x in ts) if ts else ""
                        out["GPS time (UTC)"] = f"{G['GPSDateStamp']} {hms}".strip()
                    if G.get("GPSImgDirection") is not None:
                        out["GPS direction"] = round(_ratio(G["GPSImgDirection"]) or 0, 1)
            except Exception:
                pass
    except Exception as e:
        out["error"] = f"not readable as an image: {e}"
    return out


# ------------------------------------------------------------------ QuickTime / MP4
CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"udta", b"edts", b"dinf"}


def _atoms(f, start, end):
    pos = start
    while pos + 8 <= end:
        f.seek(pos)
        hdr = f.read(8)
        if len(hdr) < 8:
            return
        size, typ = struct.unpack(">I4s", hdr)
        hl = 8
        if size == 1:
            size = struct.unpack(">Q", f.read(8))[0]
            hl = 16
        elif size == 0:
            size = end - pos
        if size < hl:
            return
        yield typ, pos + hl, pos + size
        pos += size


def _mac_time(v):
    if not v:
        return ""
    try:
        return dt.datetime.fromtimestamp(v - MAC_EPOCH, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return ""


ISO6709 = re.compile(r"([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?")


def video_meta(path: Path) -> dict:
    out: dict = {}
    size = os.path.getsize(path)
    keys_list: list[str] = []
    with open(path, "rb") as f:
        def walk(start, end, depth=0):
            for typ, a, b in _atoms(f, start, end):
                if typ == b"ftyp":
                    f.seek(a)
                    out["Container brand"] = f.read(4).decode("latin-1").strip()
                elif typ == b"mvhd":
                    f.seek(a)
                    ver = f.read(1)[0]
                    f.read(3)
                    if ver == 1:
                        c, m, ts, du = struct.unpack(">QQIQ", f.read(28))
                    else:
                        c, m, ts, du = struct.unpack(">IIII", f.read(16))
                    out["Created (container)"] = _mac_time(c)
                    out["Modified (container)"] = _mac_time(m)
                    if ts:
                        out["Duration"] = f"{du / ts:.2f} s"
                elif typ == b"tkhd":
                    f.seek(a)
                    ver = f.read(1)[0]
                    f.seek(b - 8)
                    w, h = struct.unpack(">II", f.read(8))
                    if w and h and "Dimensions" not in out:
                        out["Dimensions"] = f"{w >> 16} × {h >> 16}"
                elif typ == b"hdlr" and depth:
                    f.seek(a + 8)
                    h = f.read(4)
                    if h in (b"vide", b"soun"):
                        out.setdefault("Tracks", [])
                        out["Tracks"].append("video" if h == b"vide" else "audio")
                elif typ in CONTAINERS:
                    walk(a, b, depth + 1)
                elif typ == b"meta":
                    f.seek(a)
                    peek = f.read(8)
                    inner = a + 4 if peek[4:8] != b"hdlr" else a       # QuickTime meta has no version field
                    walk(inner, b, depth + 1)
                elif typ == b"keys":
                    f.seek(a + 4)
                    n = struct.unpack(">I", f.read(4))[0]
                    for _ in range(min(n, 200)):
                        ks = struct.unpack(">I", f.read(4))[0]
                        f.read(4)
                        keys_list.append(f.read(ks - 8).decode("utf-8", "replace"))
                elif typ == b"ilst":
                    for t2, a2, b2 in _atoms(f, a, b):
                        idx = struct.unpack(">I", t2)[0]
                        name = keys_list[idx - 1] if 0 < idx <= len(keys_list) else t2.decode("latin-1", "replace")
                        for t3, a3, b3 in _atoms(f, a2, b2):
                            if t3 == b"data":
                                f.seek(a3 + 8)
                                val = f.read(min(b3 - a3 - 8, 4096))
                                _qt_key(out, name, val)
                elif typ in (b"\xa9xyz", b"\xa9mak", b"\xa9mod", b"\xa9swr", b"\xa9day", b"\xa9too", b"\xa9nam"):
                    f.seek(a)
                    raw = f.read(min(b - a, 1024))
                    if len(raw) > 4:
                        ln = struct.unpack(">H", raw[:2])[0]
                        val = raw[4:4 + ln] if ln else raw[4:]
                    else:
                        val = raw
                    _qt_key(out, {b"\xa9xyz": "location", b"\xa9mak": "make", b"\xa9mod": "model",
                                  b"\xa9swr": "software", b"\xa9day": "creationdate", b"\xa9too": "encoder",
                                  b"\xa9nam": "title"}[typ], val)
        try:
            walk(0, size)
        except (struct.error, OSError, IndexError, ValueError) as e:
            out["note"] = f"metadata partly read ({e})"
    if "Tracks" in out:
        out["Tracks"] = ", ".join(out["Tracks"])
    return out


def _qt_key(out, name, val: bytes):
    s = val.decode("utf-8", "replace").strip("\x00 ")
    k = name.split(".")[-1].lower()
    label = {"location": "Location (ISO 6709)", "iso6709": "Location (ISO 6709)", "make": "Make", "model": "Model",
             "software": "Software", "creationdate": "Creation date (device)", "encoder": "Encoder",
             "title": "Title", "author": "Author", "description": "Description"}.get(k)
    if not label:
        if k in ("accuracy.horizontal", "horizontal"):
            label = "Location accuracy (m)"
        elif name.startswith("com.apple.quicktime"):
            label = name.replace("com.apple.quicktime.", "QuickTime ")
        else:
            return
    out[label] = s
    if "ISO 6709" in label:
        m = ISO6709.match(s)
        if m:
            out["GPS latitude"] = float(m.group(1))
            out["GPS longitude"] = float(m.group(2))
            if m.group(3):
                out["GPS altitude (m)"] = float(m.group(3))


IMAGE_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tif", ".tiff", ".heic", ".heif", ".dng"}
VIDEO_EXT = {".mp4", ".mov", ".m4v", ".3gp", ".3g2", ".m4a", ".qt"}


def metadata(path: Path, name: str = "") -> dict:
    name = name or path.name
    ext = os.path.splitext(name)[1].lower()
    with open(path, "rb") as f:
        head = f.read(16)
    is_qt = len(head) > 12 and head[4:8] in (b"ftyp", b"moov", b"wide", b"mdat") and \
        not head[8:12] in (b"heic", b"heix", b"mif1", b"msf1")
    st = path.stat()
    res = {"file": {"Name": name, "Size": st.st_size}}
    if is_qt or ext in VIDEO_EXT and not head[8:12] in (b"heic", b"mif1"):
        res["media"] = video_meta(path)
        res["kind"] = "video"
    elif ext in IMAGE_EXT or head[:3] == b"\xff\xd8\xff" or head[:4] == b"\x89PNG" or head[8:12] in (b"heic", b"mif1"):
        res["media"] = image_meta(path)
        res["kind"] = "image"
    else:
        res["media"] = {}
        res["kind"] = "other"
    m = res["media"]
    if "GPS latitude" in m:
        res["gps"] = {"lat": m["GPS latitude"], "lon": m["GPS longitude"]}
    return res
