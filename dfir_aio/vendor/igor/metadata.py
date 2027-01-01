"""Pure-stdlib media metadata extraction — no external tools required.

Parses EXIF (JPEG / HEIC), image headers (PNG/GIF/BMP/WebP), and ISO-BMFF
movie atoms (MP4/MOV/M4V/3GP) for the forensically useful fields: capture
timestamps, GPS coordinates, device make/model, dimensions and duration.
Also extracts an embedded JPEG preview from HEIC so those images can display
in a browser that can't decode HEVC.
"""
from __future__ import annotations

import datetime
import os
import struct
from pathlib import Path

# ---- EXIF / TIFF -----------------------------------------------------------
_EXIF_TAGS = {0x010F: "Make", 0x0110: "Model", 0x0112: "Orientation",
              0x0131: "Software", 0x0132: "ModifyDate", 0x9003: "DateTimeOriginal",
              0x9004: "CreateDate", 0xA002: "PixelXDimension", 0xA003: "PixelYDimension",
              0x8827: "ISO", 0x920A: "FocalLength", 0x010E: "ImageDescription",
              0xA430: "OwnerName", 0xA431: "BodySerialNumber"}
_GPS_TAGS = {1: "GPSLatitudeRef", 2: "GPSLatitude", 3: "GPSLongitudeRef", 4: "GPSLongitude",
             5: "GPSAltitudeRef", 6: "GPSAltitude", 7: "GPSTimeStamp", 29: "GPSDateStamp"}
_FMT = {1: ("B", 1), 2: ("s", 1), 3: ("H", 2), 4: ("I", 4), 5: ("II", 8),
        7: ("s", 1), 9: ("i", 4), 10: ("ii", 8)}


def _ratio(v):
    try:
        return v[0] / v[1] if v[1] else 0.0
    except (TypeError, ZeroDivisionError, IndexError):
        return 0.0


def _read_ifd(buf, off, endian, tagmap):
    out = {}
    thumb = {}
    if off <= 0 or off + 2 > len(buf):
        return out, thumb, {}, 0
    (n,) = struct.unpack(endian + "H", buf[off:off + 2])
    p = off + 2
    sub = {}
    for _ in range(n):
        if p + 12 > len(buf):
            break
        tag, typ, cnt = struct.unpack(endian + "HHI", buf[p:p + 8])
        if typ not in _FMT:
            p += 12
            continue
        fchar, fsize = _FMT[typ]
        total = fsize * cnt
        if total <= 4:
            raw = buf[p + 8:p + 8 + total]
        else:
            (vo,) = struct.unpack(endian + "I", buf[p + 8:p + 12])
            raw = buf[vo:vo + total] if vo + total <= len(buf) else b""
        val = _decode(raw, typ, cnt, endian, fchar, fsize)
        if tag == 0x8769:  # EXIF sub-IFD
            sub["exif"] = val
        elif tag == 0x8825:  # GPS IFD
            sub["gps"] = val
        elif tag == 0x0201:  # thumbnail offset
            thumb["off"] = val
        elif tag == 0x0202:  # thumbnail length
            thumb["len"] = val
        elif tag in tagmap:
            out[tagmap[tag]] = val
        p += 12
    (nxt,) = struct.unpack(endian + "I", buf[p:p + 4]) if p + 4 <= len(buf) else (0,)
    return out, thumb, sub, nxt


def _decode(raw, typ, cnt, endian, fchar, fsize):
    if typ in (2,):  # ASCII
        return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")
    vals = []
    for i in range(cnt):
        chunk = raw[i * fsize:(i + 1) * fsize]
        if len(chunk) < fsize:
            break
        if typ in (5, 10):  # rational
            a, b = struct.unpack(endian + fchar, chunk)
            vals.append((a, b))
        else:
            vals.append(struct.unpack(endian + fchar, chunk)[0])
    if len(vals) == 1:
        return vals[0]
    return vals


def _parse_tiff(buf):
    if len(buf) < 8:
        return {}, {}, b""
    endian = "<" if buf[:2] == b"II" else ">" if buf[:2] == b"MM" else None
    if not endian:
        return {}, {}, b""
    (ifd0,) = struct.unpack(endian + "I", buf[4:8])
    res = _read_ifd(buf, ifd0, endian, _EXIF_TAGS)
    out0, thumb, sub, nxt = res
    info = dict(out0)
    if "exif" in sub:
        e, _t, _s, _n = _read_ifd(buf, sub["exif"], endian, _EXIF_TAGS)
        info.update(e)
    gps = {}
    if "gps" in sub:
        g, _t, _s, _n = _read_ifd(buf, sub["gps"], endian, _GPS_TAGS)
        gps = _gps_to_decimal(g)
    # embedded thumbnail from IFD1
    thumb_bytes = b""
    if nxt:
        _o1, t1, _s1, _n1 = _read_ifd(buf, nxt, endian, _EXIF_TAGS)
        if "off" in t1 and "len" in t1:
            o, l = t1["off"], t1["len"]
            if isinstance(o, int) and isinstance(l, int) and o + l <= len(buf):
                cand = buf[o:o + l]
                if cand[:2] == b"\xff\xd8":
                    thumb_bytes = cand
    return info, gps, thumb_bytes


def _gps_to_decimal(g):
    out = {}
    def dms(v, ref):
        try:
            d = _ratio(v[0]); m = _ratio(v[1]); s = _ratio(v[2])
            dec = d + m / 60 + s / 3600
            if ref in ("S", "W"):
                dec = -dec
            return round(dec, 6)
        except (TypeError, IndexError):
            return None
    if "GPSLatitude" in g and "GPSLongitude" in g:
        lat = dms(g["GPSLatitude"], g.get("GPSLatitudeRef", "N"))
        lon = dms(g["GPSLongitude"], g.get("GPSLongitudeRef", "E"))
        if lat is not None and lon is not None:
            out["GPSPosition"] = f"{lat}, {lon}"
            out["GPSLatitude"] = lat
            out["GPSLongitude"] = lon
            out["GoogleMaps"] = f"https://maps.google.com/?q={lat},{lon}"
    if "GPSAltitude" in g:
        out["GPSAltitude"] = round(_ratio(g["GPSAltitude"]), 1)
    if "GPSDateStamp" in g:
        out["GPSDateStamp"] = g["GPSDateStamp"]
    return out


def _jpeg_exif(fp):
    with open(fp, "rb") as f:
        data = f.read(2)
        if data != b"\xff\xd8":
            return {}, {}, b""
        while True:
            hdr = f.read(2)
            if len(hdr) < 2 or hdr[0] != 0xFF:
                break
            marker = hdr[1]
            if marker in (0xD9, 0xDA):
                break
            (seg,) = struct.unpack(">H", f.read(2))
            body = f.read(seg - 2)
            if marker == 0xE1 and body[:6] == b"Exif\x00\x00":
                return _parse_tiff(body[6:])
    return {}, {}, b""


# ---- ISO-BMFF (HEIC + MP4/MOV) --------------------------------------------
def _iter_boxes(f, end, start=0):
    f.seek(start)
    while f.tell() < end:
        pos = f.tell()
        hdr = f.read(8)
        if len(hdr) < 8:
            break
        size, typ = struct.unpack(">I4s", hdr)
        if size == 1:
            (size,) = struct.unpack(">Q", f.read(8))
            head = 16
        elif size == 0:
            size = end - pos
            head = 8
        else:
            head = 8
        yield typ.decode("latin1"), pos, size, head
        if size < head:
            break
        f.seek(pos + size)


def _find_box(f, path, end, start=0):
    """Descend a '/'-separated box path, return (pos, size, head) of the last box."""
    cur_start, cur_end = start, end
    found = None
    for part in path.split("/"):
        found = None
        for typ, pos, size, head in _iter_boxes(f, cur_end, cur_start):
            if typ == part:
                found = (pos, size, head)
                cur_start, cur_end = pos + head, pos + size
                break
        if not found:
            return None
    return found


def _heic_meta(fp):
    info = {}; gps = {}; thumb = b""
    try:
        sz = os.path.getsize(fp)
        with open(fp, "rb") as f:
            # dimensions: meta/iprp/ipco/ispe
            box = _find_box(f, "meta/iprp/ipco/ispe", sz)
            if box:
                f.seek(box[0] + box[2] + 4)  # skip version/flags
                w, h = struct.unpack(">II", f.read(8))
                info["ImageWidth"] = w; info["ImageHeight"] = h
            # EXIF item: meta box holds iinf/iloc; simplest robust approach:
            # scan the file for the 'Exif\0\0'+TIFF header and parse it.
            f.seek(0)
            blob = f.read(min(sz, 4_000_000))
            idx = blob.find(b"Exif\x00\x00")
            if idx != -1:
                ex, g, th = _parse_tiff(blob[idx + 6:])
                info.update({k: v for k, v in ex.items() if k not in info})
                gps.update(g); thumb = th
            if not thumb:
                # fall back: first embedded JPEG (SOI..EOI) if any
                j = blob.find(b"\xff\xd8\xff")
                if j != -1:
                    e = blob.find(b"\xff\xd9", j)
                    if e != -1:
                        thumb = blob[j:e + 2]
    except (OSError, struct.error):
        pass
    return info, gps, thumb


_MAC_EPOCH = 2082844800  # seconds between 1904-01-01 and 1970-01-01


def _mp4_meta(fp):
    info = {}; gps = {}
    try:
        sz = os.path.getsize(fp)
        with open(fp, "rb") as f:
            mvhd = _find_box(f, "moov/mvhd", sz)
            if mvhd:
                f.seek(mvhd[0] + mvhd[2])
                ver = f.read(1)[0]; f.read(3)
                if ver == 1:
                    ctime, mtime = struct.unpack(">QQ", f.read(16))
                    ts, = struct.unpack(">I", f.read(4)); dur, = struct.unpack(">Q", f.read(8))
                else:
                    ctime, mtime, ts, dur = struct.unpack(">IIII", f.read(16))
                if ctime:
                    info["CreateDate"] = _fmt_mac(ctime)
                if mtime:
                    info["ModifyDate"] = _fmt_mac(mtime)
                if ts:
                    info["Duration"] = _fmt_dur(dur / ts)
            tkhd = _find_box(f, "moov/trak/tkhd", sz)
            if tkhd:
                f.seek(tkhd[0] + tkhd[2])
                ver = f.read(1)[0]; f.read(3)
                f.read(16 if ver == 1 else 8)  # times
                f.read(8)  # track id + reserved
                f.read(16 if ver == 1 else 8)  # duration region padding (approx)
                f.seek(tkhd[0] + tkhd[1] - 8)  # width/height are last 8 bytes of tkhd
                w, h = struct.unpack(">II", f.read(8))
                info["ImageWidth"] = w >> 16; info["ImageHeight"] = h >> 16
            # GPS in udta/©xyz (ISO-6709)
            for p in ("moov/udta", "moov/meta/udta"):
                ud = _find_box(f, p, sz)
                if not ud:
                    continue
                for typ, pos, size, head in _iter_boxes(f, ud[0] + ud[1], ud[0] + ud[2]):
                    if typ in ("\xa9xyz", "xyz "):
                        f.seek(pos + head)
                        raw = f.read(size - head)
                        s = raw[2:].decode("latin1", "replace") if len(raw) > 2 else ""
                        loc = _parse_iso6709(s)
                        if loc:
                            gps["GPSPosition"] = loc
                            gps["GoogleMaps"] = f"https://maps.google.com/?q={loc.replace(' ', '')}"
    except (OSError, struct.error):
        pass
    return info, gps


def _parse_iso6709(s):
    import re
    m = re.match(r"([+-]\d+\.?\d*)([+-]\d+\.?\d*)", s or "")
    if m:
        return f"{float(m.group(1))}, {float(m.group(2))}"
    return ""


def _fmt_mac(secs):
    try:
        return datetime.datetime.utcfromtimestamp(secs - _MAC_EPOCH).strftime("%Y-%m-%d %H:%M:%S") + " UTC"
    except (OverflowError, OSError, ValueError):
        return str(secs)


def _fmt_dur(sec):
    sec = int(sec)
    h, r = divmod(sec, 3600); m, s = divmod(r, 60)
    return (f"{h}:{m:02d}:{s:02d}" if h else f"{m}:{s:02d}")


# ---- simple image headers --------------------------------------------------
def _img_dims(fp):
    info = {}
    try:
        with open(fp, "rb") as f:
            head = f.read(32)
        if head[:8] == b"\x89PNG\r\n\x1a\n":
            w, h = struct.unpack(">II", head[16:24]); info.update(ImageWidth=w, ImageHeight=h, FileType="PNG")
        elif head[:6] in (b"GIF87a", b"GIF89a"):
            w, h = struct.unpack("<HH", head[6:10]); info.update(ImageWidth=w, ImageHeight=h, FileType="GIF")
        elif head[:2] == b"BM":
            with open(fp, "rb") as f:
                f.seek(18); w, h = struct.unpack("<ii", f.read(8)); info.update(ImageWidth=w, ImageHeight=abs(h), FileType="BMP")
        elif head[:4] == b"RIFF" and head[8:12] == b"WEBP":
            info["FileType"] = "WEBP"
    except (OSError, struct.error):
        pass
    return info


# ---- public ----------------------------------------------------------------
def extract(fp):
    """Return grouped metadata: {General, Image, EXIF, GPS, Video}."""
    ext = os.path.splitext(fp)[1].lower()
    g = {"FileName": os.path.basename(fp)}
    try:
        st = os.stat(fp)
        g["FileSize"] = _human(st.st_size)
        g["FileModified"] = datetime.datetime.utcfromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S") + " UTC"
    except OSError:
        pass
    image = {}; exif = {}; gps = {}; video = {}
    try:
        if ext in (".jpg", ".jpeg"):
            info, gp, _t = _jpeg_exif(fp); exif.update(info); gps.update(gp); image.update(_img_dims(fp)); image["FileType"] = "JPEG"
        elif ext in (".heic", ".heif"):
            info, gp, _t = _heic_meta(fp); exif.update(info); gps.update(gp); image["FileType"] = "HEIC"
            if "ImageWidth" in info:
                image["ImageWidth"] = info.pop("ImageWidth"); image["ImageHeight"] = info.pop("ImageHeight")
        elif ext in (".png", ".gif", ".bmp", ".webp"):
            image.update(_img_dims(fp))
        elif ext in (".mp4", ".mov", ".m4v", ".3gp", ".m4a"):
            info, gp = _mp4_meta(fp); video.update(info); gps.update(gp); video["FileType"] = ext[1:].upper()
    except Exception as e:  # noqa: BLE001
        g["_warn"] = str(e)
    out = {}
    if g: out["General"] = g
    if image: out["Image"] = image
    if exif: out["EXIF"] = exif
    if gps: out["GPS"] = gps
    if video: out["Video"] = video
    if len(out) == 1:
        out["_note"] = "No embedded metadata found (only basic file info)."
    return out


def embedded_jpeg(fp):
    """Return bytes of an embedded JPEG preview (HEIC/JPEG-with-thumbnail), or b''."""
    ext = os.path.splitext(fp)[1].lower()
    try:
        if ext in (".heic", ".heif"):
            _i, _g, th = _heic_meta(fp)
            return th or b""
        if ext in (".jpg", ".jpeg"):
            _i, _g, th = _jpeg_exif(fp)
            return th or b""
    except Exception:  # noqa: BLE001
        pass
    return b""


def _human(n):
    units = ("B", "KB", "MB", "GB", "TB")
    f = float(n)
    for u in units:
        if f < 1024 or u == units[-1]:
            return f"{int(n)} {u}" if u == "B" else f"{f:.1f} {u}"
        f /= 1024
    return f"{n} B"
