r"""Offline recovery of saved browser passwords from acquired evidence (no live browser, nothing cracked by
brute force). Two engines:

* Chromium (Chrome + Microsoft Edge, Windows): the saved logins live in the profile's "Login Data" SQLite
  (usernames plaintext, passwords encrypted). Since v80 each password is AES-256-GCM, and that AES key sits in
  the profile's "Local State" wrapped with Windows DPAPI, which is keyed to the user's account. So decryption
  needs: Login Data, Local State, the user's DPAPI master key file (…\Microsoft\Protect\<SID>\<GUID>), the SID,
  and the user's Windows logon password. All of that comes out of the image; the examiner supplies the password.

* Firefox / Tor: logins.json + key4.db (NSS). Decryptable from the profile alone unless a primary password is
  set. (Implemented in firefox_decrypt via the same module family; this file is the Chromium/DPAPI engine.)

Nothing here is a password cracker: without the user's password (Chromium) or the profile keys (Firefox) the
data stays encrypted, exactly as the OS intends.

    python browserdecrypt.py chromium --login-data LD --local-state LS --protect-dir DIR --sid SID \
            --password PW [--web-data WD] --out out.jsonl
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import struct
import sqlite3
import sys
from pathlib import Path

try:
    from Cryptodome.Cipher import AES, DES3
except ImportError:  # pragma: no cover - fall back to the Crypto namespace
    from Crypto.Cipher import AES, DES3

# ---- Windows ALG_IDs --------------------------------------------------------------------------------------
CALG_SHA1, CALG_SHA256, CALG_SHA512 = 0x8004, 0x800C, 0x800E
CALG_3DES, CALG_AES128, CALG_AES256 = 0x6603, 0x660E, 0x6610
_HASH = {CALG_SHA1: ("sha1", 20, 64), CALG_SHA256: ("sha256", 32, 64), CALG_SHA512: ("sha512", 64, 128)}
_CIPH = {CALG_3DES: (24, 8), CALG_AES128: (16, 16), CALG_AES256: (32, 16)}


def _hname(alg):
    return _HASH.get(alg, ("sha1", 20, 64))[0]


def _cbc_decrypt(cipher_alg, key, iv, data):
    if cipher_alg == CALG_3DES:
        return DES3.new(key, DES3.MODE_CBC, iv).decrypt(data)
    return AES.new(key, AES.MODE_CBC, iv).decrypt(data)


def _pbkdf2(password_key, salt, dklen, rounds, hash_alg):
    return hashlib.pbkdf2_hmac(_hname(hash_alg), password_key, salt, rounds, dklen)


# ---- DPAPI master key -------------------------------------------------------------------------------------
def _pwd_hash(password: str) -> bytes:
    return hashlib.sha1(password.encode("utf-16-le")).digest()


def _derive_sid_key(pwdhash: bytes, sid: str) -> bytes:
    return hmac.new(pwdhash, (sid + "\0").encode("utf-16-le"), hashlib.sha1).digest()


def _decrypt_masterkey_blob(mkblob: bytes, sid_key: bytes):
    """Decrypt one MasterKey sub-blob -> the 64-byte DPAPI master key (or None if the password is wrong)."""
    salt = mkblob[4:20]
    rounds = struct.unpack("<I", mkblob[20:24])[0]
    hash_alg = struct.unpack("<I", mkblob[24:28])[0]
    ciph_alg = struct.unpack("<I", mkblob[28:32])[0]
    enc = mkblob[32:]
    keylen, ivlen = _CIPH.get(ciph_alg, (32, 16))
    derived = _pbkdf2(sid_key, salt, keylen + ivlen, rounds, hash_alg)
    clear = _cbc_decrypt(ciph_alg, derived[:keylen], derived[keylen:keylen + ivlen], enc)
    hlen = _HASH.get(hash_alg, ("sha1", 20, 64))[1]
    hmac_salt, hmac_stored, key = clear[:16], clear[16:16 + hlen], clear[-64:]
    h1 = hmac.new(sid_key, hmac_salt, _hname(hash_alg)).digest()
    h2 = hmac.new(h1, key, _hname(hash_alg)).digest()
    return key if hmac.compare_digest(h2, hmac_stored) else None


def load_masterkeys(protect_dir: str, sid: str, password: str) -> dict:
    """Decrypt every master key file under the user's Protect\\<SID> folder -> {guid_lower: 64-byte key}."""
    out = {}
    sid_key = _derive_sid_key(_pwd_hash(password), sid)
    base = Path(protect_dir)
    files = [p for p in base.rglob("*") if p.is_file()] if base.is_dir() else [base]
    for f in files:
        name = f.name.lower()
        if len(name) != 36 or name.count("-") != 4:        # master key files are named by their GUID
            continue
        try:
            data = f.read_bytes()
            # header (128 bytes): version(4) + unused(8) + guid(72, utf-16le) + unused(8) + policy(4) +
            #   4x QWORD sizes(32). Then the MasterKey / BackupKey / CredHist / DomainKey sub-blobs.
            mk_sz, bk_sz, ch_sz, dk_sz = struct.unpack("<QQQQ", data[96:128])
            mkblob = data[128:128 + mk_sz]
            key = _decrypt_masterkey_blob(mkblob, sid_key)
            if key:
                out[name] = key
        except (struct.error, ValueError, OSError):
            continue
    return out


# ---- DPAPI blob -------------------------------------------------------------------------------------------
def _guid_to_str(b: bytes) -> str:
    d = struct.unpack("<IHH", b[:8])
    return ("%08x-%04x-%04x-%s-%s" % (d[0], d[1], d[2], b[8:10].hex(), b[10:16].hex())).lower()


def _crypt_derive_key(h: bytes, keylen: int, hash_alg: int) -> bytes:
    if len(h) >= keylen:
        return h[:keylen]
    bs = _HASH.get(hash_alg, ("sha1", 20, 64))[2]
    hn = _hname(hash_alg)
    ipad = bytes((h[i] if i < len(h) else 0) ^ 0x36 for i in range(bs))
    opad = bytes((h[i] if i < len(h) else 0) ^ 0x5C for i in range(bs))
    return (hashlib.new(hn, ipad).digest() + hashlib.new(hn, opad).digest())[:keylen]


def dpapi_decrypt(blob: bytes, masterkeys: dict, entropy: bytes = b"") -> bytes:
    """Decrypt a DPAPI blob given the pool of decrypted master keys."""
    # version(4) provider(16) blobver(4) guidMK(16) flags(4) descLen(4)+desc cryptAlg(4) algLen(4)
    #   saltLen(4)+salt hmacKeyLen(4)+hmackey hashAlg(4) hashLen(4) hmac2Len(4)+hmac2 dataLen(4)+data signLen(4)+sign
    p = 4 + 16 + 4
    guid = _guid_to_str(blob[p:p + 16]); p += 16
    p += 4                                                   # flags
    desc_len = struct.unpack("<I", blob[p:p + 4])[0]; p += 4 + desc_len
    ciph_alg = struct.unpack("<I", blob[p:p + 4])[0]; p += 4
    p += 4                                                   # key length bits
    salt_len = struct.unpack("<I", blob[p:p + 4])[0]; p += 4
    salt = blob[p:p + salt_len]; p += salt_len
    hk_len = struct.unpack("<I", blob[p:p + 4])[0]; p += 4 + hk_len
    hash_alg = struct.unpack("<I", blob[p:p + 4])[0]; p += 4
    p += 4                                                   # hash length bits
    h2_len = struct.unpack("<I", blob[p:p + 4])[0]; p += 4 + h2_len
    data_len = struct.unpack("<I", blob[p:p + 4])[0]; p += 4
    data = blob[p:p + data_len]
    mk = masterkeys.get(guid)
    if not mk:
        raise KeyError(f"master key {guid} not available")
    mk_sha1 = hashlib.sha1(mk).digest()
    sk = hmac.new(mk_sha1, salt + entropy, _hname(hash_alg)).digest()
    keylen, _iv = _CIPH.get(ciph_alg, (32, 16))
    key = _crypt_derive_key(sk, keylen, hash_alg)
    clear = _cbc_decrypt(ciph_alg, key, b"\0" * _CIPH.get(ciph_alg, (32, 16))[1], data)
    # strip PKCS#7 padding if present
    if clear and 1 <= clear[-1] <= 16:
        clear = clear[:-clear[-1]]
    return clear


# ---- Chromium ---------------------------------------------------------------------------------------------
def chromium_aes_key(local_state_path: str, masterkeys: dict):
    """The v80+ app-bound AES key from Local State. Returns None for pre-v80 Chrome/Edge (no os_crypt key) -
    there the passwords are raw DPAPI blobs decrypted directly with the master key, no AES layer."""
    try:
        ls = json.loads(Path(local_state_path).read_text(encoding="utf-8", errors="replace"))
        enc = base64.b64decode(ls["os_crypt"]["encrypted_key"])
    except (OSError, ValueError, KeyError):
        return None
    if enc[:5] != b"DPAPI":
        return None
    return dpapi_decrypt(enc[5:], masterkeys)


def _decrypt_value(blob: bytes, aeskey: bytes, masterkeys: dict):
    if not blob:
        return "", ""
    if blob[:3] in (b"v10", b"v11"):
        try:
            nonce, ct, tag = blob[3:15], blob[15:-16], blob[-16:]
            pw = AES.new(aeskey, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct, tag)
            return pw.decode("utf-8", "replace"), "AES-GCM"
        except (ValueError, KeyError) as e:
            return "", f"error: {e}"
    try:                                                     # legacy pre-v80 DPAPI blob
        return dpapi_decrypt(blob, masterkeys).decode("utf-8", "replace"), "DPAPI"
    except (ValueError, KeyError, struct.error) as e:
        return "", f"error: {e}"


def chromium(args) -> int:
    password = os.environ.get("BROWSERDECRYPT_PW")
    if password is None:
        password = args.password or ""
    mks = load_masterkeys(args.protect_dir, args.sid, password)
    if not mks:
        print("[error] No DPAPI master key could be decrypted — wrong password, SID, or master key file.", flush=True)
        return 2
    print(f"[ok] decrypted {len(mks)} DPAPI master key(s)", flush=True)
    aeskey = chromium_aes_key(args.local_state, mks)
    print("[ok] unwrapped v80+ AES key from Local State" if aeskey
          else "[info] no Local State AES key (pre-v80 Chrome/Edge) — decrypting password blobs via DPAPI directly",
          flush=True)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    n = nok = 0
    with open(out, "w", encoding="utf-8") as fo:
        con = sqlite3.connect(f"file:{Path(args.login_data).as_posix()}?immutable=1", uri=True)
        con.row_factory = sqlite3.Row
        try:
            rows = con.execute("SELECT origin_url, username_value, password_value, "
                               "date_created, date_last_used FROM logins").fetchall()
        except sqlite3.Error:
            rows = con.execute("SELECT origin_url, username_value, password_value FROM logins").fetchall()
        for r in rows:
            pw, method = _decrypt_value(r["password_value"], aeskey, mks)
            n += 1
            nok += 1 if pw else 0
            fo.write(json.dumps({"browser": "chromium", "url": r["origin_url"],
                                 "username": r["username_value"], "password": pw, "method": method,
                                 "source": args.login_data}) + "\n")
        con.close()
    print(f"Chromium: {nok}/{n} passwords decrypted -> {out}", flush=True)
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="engine", required=True)
    c = sub.add_parser("chromium")
    c.add_argument("--login-data", required=True)
    c.add_argument("--local-state", required=True)
    c.add_argument("--protect-dir", required=True, help="the user's ...\\Microsoft\\Protect\\<SID> folder")
    c.add_argument("--sid", required=True)
    c.add_argument("--password", default="", help="prefer the BROWSERDECRYPT_PW env var over this")
    c.add_argument("--web-data", default="")
    c.add_argument("--out", required=True)
    c.set_defaults(func=chromium)
    a = ap.parse_args()
    sys.exit(a.func(a))


if __name__ == "__main__":
    main()
