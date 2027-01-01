"""Offline SQLCipher decryption — turns an encrypted app database (Signal's
signal.db, and other SQLCipher stores) into a plain SQLite file Igor can parse,
given the key recovered from the Android Keystore / iOS Keychain.

Method (matches Magnet AXIOM AX300 Module 9 for Signal):
  * Signal stores the SQLCipher secret in the Android Keystore under package
    org.thoughtcrime.securesms, entry 'pref_database_encrypted_secret'. The
    tool-decrypted value (hex) is used as the SQLCipher *passphrase*.
  * Signal's cipher settings: page size 4096, KDF iterations = 1, and SHA1 for
    both the HMAC and the KDF algorithm (otherwise SQLCipher-4 defaults).

No native SQLCipher build is required: the page format is decrypted here with
PBKDF2-HMAC + HMAC from the standard library and AES-CBC from `cryptography`
(preferred) or `pycryptodome`. One of those two crypto libraries must be
installed; a wrong result is never silently produced.
"""
from __future__ import annotations
import hashlib
import hmac
import struct

SQLITE_HEADER = b"SQLite format 3\x00"
_DEFAULT_PAGE = 4096


# --------------------------------------------------------------- AES backend
def _aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        return d.update(data) + d.finalize()
    except Exception:  # noqa: BLE001
        pass
    try:
        from Crypto.Cipher import AES  # pycryptodome
        return AES.new(key, AES.MODE_CBC, iv).decrypt(data)
    except Exception:  # noqa: BLE001
        pass
    try:
        from Cryptodome.Cipher import AES  # pycryptodomex (independent namespace)
        return AES.new(key, AES.MODE_CBC, iv).decrypt(data)
    except Exception:  # noqa: BLE001
        pass
    raise RuntimeError(
        "No AES backend available to decrypt SQLCipher. Install 'cryptography' "
        "(pip install cryptography), 'pycryptodome', or 'pycryptodomex'.")


def looks_encrypted(path) -> bool:
    """True if the file is NOT a plaintext SQLite database (so likely SQLCipher)."""
    try:
        with open(path, "rb") as f:
            return f.read(16) != SQLITE_HEADER
    except OSError:
        return False


_HASH = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}
_HMAC_SZ = {"sha1": 20, "sha256": 32, "sha512": 64}


def decrypt(raw: bytes, passphrase, *, kdf_iter=1, hmac_algo="sha1", kdf_algo="sha1",
            page_size=_DEFAULT_PAGE, raw_key=False, fast_kdf_iter=2, verify=True):
    """Decrypt SQLCipher `raw` bytes → plaintext SQLite bytes.

    passphrase : str/bytes passphrase (PBKDF2-derived) unless raw_key=True, in
                 which case it is the 32-byte key (hex str or bytes) used directly.
    Returns plaintext bytes. Raises ValueError if the HMAC does not verify on the
    first page (wrong key / settings) when verify=True.
    """
    if isinstance(passphrase, str):
        passphrase = passphrase.encode()
    salt = raw[:16]
    keylen = 32
    if raw_key:
        key = bytes.fromhex(passphrase.decode()) if len(passphrase) in (64, 96) else passphrase
        key = key[:keylen]
    else:
        key = hashlib.pbkdf2_hmac(kdf_algo, passphrase, salt, kdf_iter, keylen)
    hmac_salt = bytes(b ^ 0x3a for b in salt)
    hmac_key = hashlib.pbkdf2_hmac(kdf_algo, key, hmac_salt, fast_kdf_iter, keylen)

    hsz = _HMAC_SZ[hmac_algo]
    reserve = 16 + hsz
    if reserve % 16:
        reserve = (reserve // 16 + 1) * 16          # round IV+HMAC up to AES block
    hfunc = _HASH[hmac_algo]

    n_pages = len(raw) // page_size
    if n_pages == 0:
        raise ValueError("file smaller than one page")
    out = bytearray()
    for p in range(n_pages):
        page = raw[p * page_size:(p + 1) * page_size]
        off = 16 if p == 0 else 0
        enc = page[off:page_size - reserve]
        iv = page[page_size - reserve:page_size - reserve + 16]
        stored = page[page_size - reserve + 16:page_size - reserve + 16 + hsz]
        if verify and p == 0:
            calc = hmac.new(hmac_key, enc + iv + struct.pack("<I", p + 1), hfunc).digest()
            if calc != stored:
                raise ValueError("HMAC mismatch — wrong key or cipher settings")
        pt = _aes_cbc_decrypt(key, iv, enc)
        out += (SQLITE_HEADER if p == 0 else b"") + pt + page[page_size - reserve:]
    return bytes(out)


def decrypt_signal(raw: bytes, secret_hex: str):
    """Signal preset: the keystore secret (hex) is the passphrase; kdf_iter=1, SHA1/SHA1."""
    return decrypt(raw, secret_hex, kdf_iter=1, hmac_algo="sha1", kdf_algo="sha1", page_size=4096)


def decrypt_file(src, dest, passphrase, **kw) -> bool:
    """Decrypt file `src` → `dest`. Returns True on success, False if it couldn't."""
    try:
        with open(src, "rb") as f:
            raw = f.read()
        pt = decrypt(raw, passphrase, **kw)
        with open(dest, "wb") as f:
            f.write(pt)
        return True
    except Exception:  # noqa: BLE001
        return False


