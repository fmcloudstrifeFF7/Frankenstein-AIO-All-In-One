"""Encryption detector: find encrypted volumes and files in evidence.

Pure classification helpers (testable) plus entropy. Used by modules/encryption_run.py over a disk image's file
catalog. Detects: BitLocker / LUKS volumes, VeraCrypt/TrueCrypt-style containers (high-entropy, headerless),
password-protected Office / PDF / ZIP / 7z / RAR, PGP/GPG, and generic high-entropy blobs.
"""
from __future__ import annotations

import math
import re
import struct


def shannon(data: bytes) -> float:
    """Shannon entropy in bits/byte (0–8). ~7.99 means random-looking (encrypted or compressed)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


CONTAINER_EXT = {".vc", ".hc", ".tc", ".dsk", ".vhd", ".img", ".dd", ".bin", ".vol", ".dat", ".crypt", ".enc",
                 ".aes", ".luks", ".vault", ".kdbx"}
COMPRESSED = (b"PK\x03\x04", b"PK\x05\x06", b"7z\xbc\xaf\x27\x1c", b"Rar!", b"\x1f\x8b", b"BZh", b"\xfd7zXZ",
              b"\xff\xd8\xff", b"\x89PNG", b"RIFF", b"\x1aE\xdf\xa3", b"ID3", b"\x00\x00\x01",
              b"ustar", b"MSCF")


def _zip_encrypted(head: bytes) -> bool:
    # local file header general-purpose bit 0 (encryption) — scan the first few entries
    off = 0
    for _ in range(8):
        i = head.find(b"PK\x03\x04", off)
        if i < 0 or i + 8 > len(head):
            break
        flag = struct.unpack_from("<H", head, i + 6)[0]
        if flag & 0x1:
            return True
        off = i + 4
    return False


def _rar_encrypted(head: bytes) -> bool:
    if head[:7] == b"Rar!\x1a\x07\x01":        # RAR5: look for header-encryption record (best-effort)
        return b"\x04" in head[8:16]
    if head[:7] == b"Rar!\x1a\x07\x00":        # RAR4: archive header flag 0x0080 = block headers encrypted
        try:
            flags = struct.unpack_from("<H", head, 10)[0]
            return bool(flags & 0x0080)
        except struct.error:
            return False
    return False


def _ole_office_encrypted(head: bytes) -> bool:
    # OLE compound file (old Office + encrypted OOXML wrapper): the encrypted OOXML has an "EncryptedPackage"
    # stream and an "EncryptionInfo" stream; names appear as UTF-16 in the directory.
    if head[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return False
    return (b"E\x00n\x00c\x00r\x00y\x00p\x00t\x00e\x00d\x00P\x00a\x00c\x00k\x00a\x00g\x00e" in head
            or b"E\x00n\x00c\x00r\x00y\x00p\x00t\x00i\x00o\x00n\x00I\x00n\x00f\x00o" in head)


def _pdf_encrypted(head: bytes, tail: bytes = b"") -> bool:
    blob = head + tail
    return b"/Encrypt" in blob and b"%PDF" in head[:1024]


def classify(name: str, head: bytes, size: int, tail: bytes = b"", sample: bytes = b"") -> dict | None:
    """Return {kind, detail, confidence} if `name`/bytes look encrypted, else None."""
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
    h = head or b""
    # --- volumes / full-disk
    if h[:8] == b"-FVE-FS-" or h[3:11] == b"-FVE-FS-":
        return {"kind": "BitLocker volume", "detail": "BitLocker FVE signature", "confidence": "high"}
    if h[:6] == b"LUKS\xba\xbe":
        return {"kind": "LUKS volume", "detail": "LUKS encrypted partition", "confidence": "high"}
    # --- explicit crypto formats
    if h[:11] == b"-----BEGIN " and b"PGP" in h[:40]:
        return {"kind": "PGP/GPG", "detail": "ASCII-armored PGP", "confidence": "high"}
    if h[:1] in (b"\x85", b"\x84", b"\x8c", b"\x99", b"\xa3", b"\xc1") and ext in (".gpg", ".pgp", ".asc"):
        return {"kind": "PGP/GPG", "detail": "OpenPGP message", "confidence": "medium"}
    if h[:8] == b"KDBX" or h[:4] == b"\x03\xd9\xa2\x9a":
        return {"kind": "KeePass database", "detail": "KeePass KDBX (encrypted)", "confidence": "high"}
    # --- password-protected documents / archives
    if _ole_office_encrypted(h):
        return {"kind": "Encrypted Office document", "detail": "OLE EncryptedPackage/EncryptionInfo", "confidence": "high"}
    if h[:4] == b"PK\x03\x04":
        if b"EncryptedPackage" in h or b"EncryptionInfo" in h:
            return {"kind": "Encrypted Office document", "detail": "OOXML encrypted package", "confidence": "high"}
        if _zip_encrypted(h):
            return {"kind": "Password-protected ZIP", "detail": "ZIP entries flagged encrypted", "confidence": "high"}
    if h[:6] == b"7z\xbc\xaf\x27\x1c" and ext == ".7z":
        # 7z header-encryption can't be confirmed from the signature alone; flag high-entropy 7z as likely
        if sample and shannon(sample) > 7.9 and size > 4096:
            return {"kind": "7-Zip archive (possibly encrypted)", "detail": "high-entropy 7z", "confidence": "low"}
    if _rar_encrypted(h):
        return {"kind": "Password-protected RAR", "detail": "RAR encryption flag", "confidence": "high"}
    if _pdf_encrypted(h, tail):
        return {"kind": "Encrypted PDF", "detail": "PDF /Encrypt dictionary", "confidence": "high"}
    # --- headerless high-entropy containers (VeraCrypt / TrueCrypt and similar)
    if sample and size >= (1 << 20):
        if any(h.startswith(sig) for sig in COMPRESSED):
            return None                                   # compressed/media, not encrypted
        ent = shannon(sample)
        if ent >= 7.985:
            # VeraCrypt/TrueCrypt volumes are a multiple of 512 and have no file signature
            mult512 = size % 512 == 0
            looks_container = ext in CONTAINER_EXT or mult512
            conf = "medium" if looks_container else "low"
            return {"kind": "Possible encrypted container (VeraCrypt/TrueCrypt)" if looks_container
                    else "High-entropy / possibly encrypted", "detail": f"entropy {ent:.3f} bits/byte, "
                    f"{'512-byte aligned, ' if mult512 else ''}no file signature", "confidence": conf}
    return None


# files worth reading for the entropy test even when their type looks plain
WANT_EXT = CONTAINER_EXT | {".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".zip", ".7z", ".rar",
                            ".gpg", ".pgp", ".asc", ".kdbx", ".kdb", ".7z", ".jpg"}  # jpg only if claimed-but-not
