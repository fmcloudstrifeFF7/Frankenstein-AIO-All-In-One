"""Igor engine — detect installed third-party apps in an iOS/Android extraction (from the SANS DFIR posters by
Mattia Epifani) and extract each app's forensic artifacts: dump SQLite tables, parse plists/XML, list media.
Pure stdlib so Igor runs anywhere. Read-only: the extraction is never modified."""
from __future__ import annotations
import fnmatch, hashlib, json, os, plistlib, re, sqlite3, sys, tarfile, tempfile, zipfile
from pathlib import Path
from . import credentials, deviceinfo, secrets

HERE = Path(__file__).resolve().parent

def load_catalog(platform):
    """Load the app catalog; works both from source and inside a PyInstaller exe."""
    candidates = [HERE / f"{platform}.json"]
    base = getattr(sys, "_MEIPASS", None)           # PyInstaller onefile temp dir
    if base:
        candidates += [Path(base) / "igor" / f"{platform}.json", Path(base) / f"{platform}.json"]
    for c in candidates:
        if c.exists():
            return json.loads(c.read_text(encoding="utf-8"))
    raise FileNotFoundError(f"catalog {platform}.json not found (looked in: {', '.join(str(c) for c in candidates)})")

def _sha1(p, cap=200_000_000):
    h = hashlib.sha1()
    try:
        with open(p, "rb") as f:
            n = 0
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk); n += len(chunk)
                if n > cap: break
    except OSError:
        return ""
    return h.hexdigest()

def _find_roots(root: Path, needle: str, maxdepth=8):
    """Directories whose path ends with `needle` (e.g. 'Containers/Data/Application' or 'data/data')."""
    needle = needle.replace("\\", "/").lower()
    out = []
    root = Path(root)
    base_depth = len(root.parts)
    for dp, dns, _fn in os.walk(root):
        d = Path(dp)
        if len(d.parts) - base_depth > maxdepth:
            dns[:] = []
            continue
        if d.as_posix().lower().endswith(needle):
            out.append(d)
    return out

def detect_platform(root: Path):
    root = Path(root)
    if _find_roots(root, "mobile/Containers/Data/Application", 10) or _find_roots(root, "Containers/Data/Application", 10):
        return "ios"
    if _find_roots(root, "data/data", 8) or _find_roots(root, "data/user/0", 8):
        return "android"
    # fallbacks
    low = root.as_posix().lower()
    if "private/var/mobile" in low: return "ios"
    return "android"

# ---------- extraction of a single file ----------
def _dump_sqlite(fp, max_rows=1000):
    out = {"tables": []}
    try:
        con = sqlite3.connect(f"file:{Path(fp).as_posix()}?mode=ro&immutable=1", uri=True)
        con.row_factory = sqlite3.Row
        tabs = [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        for t in tabs:
            try:
                n = con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                cols = [c[1] for c in con.execute(f'PRAGMA table_info("{t}")')]
                rows = [dict(r) for r in con.execute(f'SELECT * FROM "{t}" LIMIT {max_rows}')]
                for r in rows:
                    for k, v in list(r.items()):
                        if isinstance(v, bytes):
                            r[k] = f"<{len(v)} bytes>"
                out["tables"].append({"name": t, "rows": n, "columns": cols, "sample": rows})
            except sqlite3.Error as e:
                out["tables"].append({"name": t, "error": str(e)})
        con.close()
    except sqlite3.Error as e:
        out["error"] = str(e)
    return out

def _dump_plist(fp):
    try:
        with open(fp, "rb") as f:
            data = plistlib.load(f)
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
    def flat(o, pre=""):
        items = {}
        if isinstance(o, dict):
            for k, v in o.items(): items.update(flat(v, f"{pre}{k}."))
        elif isinstance(o, (list, tuple)):
            for i, v in enumerate(o): items.update(flat(v, f"{pre}{i}."))
        else:
            items[pre.rstrip(".")] = o if isinstance(o, (str, int, float, bool)) or o is None else str(o)
        return items
    return {"values": flat(data)}

def _dump_xml(fp, cap=40000):
    try:
        t = Path(fp).read_text(encoding="utf-8", errors="replace")[:cap]
        return {"text": t}
    except OSError as e:
        return {"error": str(e)}

def extract_file(fp, ftype):
    ft = (ftype or "").lower()
    info = {}
    try:
        st = os.stat(fp); info["size"] = st.st_size; info["mtime"] = int(st.st_mtime)
    except OSError:
        info["size"] = None
    info["sha1"] = _sha1(fp)
    if ft == "sqlite" or str(fp).lower().endswith((".db", ".sqlite", ".sqlite3")):
        info["sqlite"] = _dump_sqlite(fp)
    elif ft == "plist" or str(fp).lower().endswith(".plist"):
        info["plist"] = _dump_plist(fp)
    elif ft == "xml" or str(fp).lower().endswith(".xml"):
        info["xml"] = _dump_xml(fp)
    return info

# ---------- app matching ----------
def _container_files(container: Path):
    files = []
    for dp, _dn, fns in os.walk(container):
        for fn in fns:
            files.append(Path(dp) / fn)
    return files

_PLACEHOLDER = re.compile(r"<[^>]*>")

def _globize(s):
    """Catalog paths/names carry placeholders (<User_ID>) and OCR spaces. Turn them into a glob."""
    s = _PLACEHOLDER.sub("*", s or "")          # <User_ID> -> *
    s = s.replace("\\", "/")
    s = re.sub(r"\s*/\s*", "/", s)                # strip OCR spaces around slashes:  "Support/ x" -> "Support/x"
    s = re.sub(r"\s+", " ", s).strip()
    # collapse runs of * (and *-with-spaces) into a single *
    s = re.sub(r"\*(\s*\*)+", "*", s)
    return s

def _match_file(container: Path, entry, limit=50):
    """Resolve a catalog entry {path,name} to real files under the container.
    Placeholder- and OCR-space-tolerant: matches the catalog pattern against each
    file's path relative to the container (case-insensitive, fnmatch semantics)."""
    rawname = (entry.get("name") or "").strip()
    pathpart = _globize(entry.get("path") or "").strip("/")
    namepart = "*" if (not rawname or rawname == "*") else _globize(rawname)
    pattern = (pathpart + "/" + namepart).strip("/") if pathpart else namepart
    pattern = pattern.lower()
    # allow the pattern to appear anywhere in the relpath; anchor with trailing match on name
    hits = []
    clen = len(container.as_posix())
    for dp, _dn, fns in os.walk(container):
        rbase = Path(dp).as_posix()[clen:].lstrip("/").lower()
        for fn in fns:
            rel = (rbase + "/" + fn.lower()).lstrip("/")
            name_ok = namepart != "*" and fnmatch.fnmatch(fn.lower(), namepart)
            path_ok = (not pathpart) or ("*" not in pathpart and ("/" + pathpart.lower() + "/") in ("/" + rbase + "/"))
            if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(rel, "*/" + pattern) \
               or (name_ok and path_ok):
                hits.append(Path(dp) / fn)
                if len(hits) >= limit:
                    return hits
    return hits


def prepare_input(path, progress=print):
    """Accept a folder, or a .zip/.tar(.gz)/.tgz archive (auto-extracted to a temp dir). Returns (root, tmpdir)."""
    p = Path(path)
    if p.is_dir():
        return p, None
    if p.is_file() and zipfile.is_zipfile(p):
        td = tempfile.mkdtemp(prefix="igor_"); progress(f"[igor] extracting zip -> {td}")
        with zipfile.ZipFile(p) as z: z.extractall(td)
        return Path(td), td
    if p.is_file() and tarfile.is_tarfile(p):
        td = tempfile.mkdtemp(prefix="igor_"); progress(f"[igor] extracting tar -> {td}")
        with tarfile.open(p) as t: t.extractall(td)
        return Path(td), td
    raise SystemExit(f"[igor] input not found or unsupported: {path}")

def is_ios_backup(root: Path):
    return (root / "Manifest.db").exists() and ((root / "Info.plist").exists() or (root / "Manifest.plist").exists())

# ---------- orchestration ----------
# --- keychain/keystore auto-detection (Cellebrite 'extras/' in-zip; Graykey in-zip + sibling) ---
_AUX_IOS_NAMES = ("keychain.plist", "keychain-2.db", "keychaindump.plist")


def _is_ios_keychain(name):
    n = name.lower()
    if n in _AUX_IOS_NAMES or n.endswith("_kc.bplist"):
        return True
    return ("keychain" in n) and n.endswith((".plist", ".bplist", ".xml"))


def _is_android_keystore(name):
    n = name.lower()
    return ("keystore" in n) or n.endswith("android_keystore.zip") or n == "android_keystore"


def _autodetect_sibling_aux(folder, stem, platform, progress):
    try:
        entries = list(Path(folder).iterdir())
    except OSError:
        return None
    want = _is_ios_keychain if platform == "ios" else _is_android_keystore
    cands = [p for p in entries if p.is_file() and want(p.name)]
    if platform == "android":
        cands += [p for p in entries if p.is_dir() and "keystore" in p.name.lower()]
    if not cands:
        return None
    pref = (stem or "")[:8].lower()
    cands.sort(key=lambda p: (0 if pref and p.name.lower().startswith(pref) else 1, len(p.name)))
    progress(f"[igor] auto-detected {'keychain' if platform == 'ios' else 'keystore'} next to extraction: {cands[0].name}")
    return str(cands[0])


def _autodetect_archive_aux(path, norm, arc, platform, tmproot, progress):
    import re
    want = _is_ios_keychain if platform == "ios" else _is_android_keystore
    extras = [(low, n, member, sz) for (low, n, member, sz) in norm
              if re.search(r"(^|/)extras/", low) and (not sz or sz < 256 * 1024 * 1024)]
    if extras:
        auxdir = tmproot / "_aux"
        picks = []
        for low, n, member, sz in extras[:200]:
            i = low.find("extras/")
            rel = n[i:] if i >= 0 else n.rsplit("/", 1)[-1]
            dest = auxdir / rel
            try:
                arc.extract(member, dest)
                picks.append((rel.rsplit("/", 1)[-1], dest))
            except Exception:  # noqa: BLE001
                pass
        if picks:
            progress(f"[igor] auto-detected Cellebrite 'extras' folder ({len(picks)} file(s))")
            for nm, dest in picks:
                if want(nm):
                    progress(f"[igor] using {'keychain' if platform == 'ios' else 'keystore'} from extras: {nm}")
                    return str(dest)
            ex = auxdir / "extras"
            return str(ex if ex.exists() else auxdir)
    sib = _autodetect_sibling_aux(Path(path).parent, Path(path).stem, platform, progress)
    if sib:
        return sib
    for low, n, member, sz in norm:
        base = low.rsplit("/", 1)[-1]
        if platform == "ios" and base != "keychain-2.db" and _is_ios_keychain(base):
            dest = tmproot / "_aux" / base
            try:
                arc.extract(member, dest)
                progress(f"[igor] using in-archive keychain: {base}")
                return str(dest)
            except Exception:  # noqa: BLE001
                pass
    return None


def _autodetect_folder_aux(root, platform, progress):
    root = Path(root)
    want = _is_ios_keychain if platform == "ios" else _is_android_keystore
    cands = [root / "extras"]
    try:
        cands += [d / "extras" for d in root.iterdir() if d.is_dir()]
    except OSError:
        pass
    for ex in cands:
        if ex.is_dir():
            try:
                for fn in sorted(os.listdir(ex)):
                    if want(fn):
                        progress(f"[igor] auto-detected {'keychain' if platform == 'ios' else 'keystore'} in extras/: {fn}")
                        return str(ex / fn)
            except OSError:
                pass
            progress("[igor] using 'extras' folder for keychain/keystore")
            return str(ex)
    return _autodetect_sibling_aux(root.parent, root.name, platform, progress)



def scan(inp, platform=None, out=None, max_rows=1000, max_media=50, copy=False, progress=print, aux=None):
    p = Path(inp)
    if not p.exists():
        raise FileNotFoundError(f"Source not found: {inp}")
    # Large FFS archives (tens of GB) must NOT be fully extracted — read catalog
    # files directly out of the archive instead.
    if p.is_file() and zipfile.is_zipfile(p):
        return scan_archive(p, "zip", platform, out, max_rows, max_media, copy, progress, aux)
    if p.is_file() and tarfile.is_tarfile(p):
        return scan_archive(p, "tar", platform, out, max_rows, max_media, copy, progress, aux)
    root, tmp = prepare_input(inp, progress)
    backup = is_ios_backup(root)
    platform = platform or ("ios" if backup else detect_platform(root))
    catalog = load_catalog(platform)
    progress(f"[igor] platform={platform}{' (iOS backup)' if backup else ''}  catalog apps={len(catalog)}")
    if aux is None:
        try:
            aux = _autodetect_folder_aux(root, platform, progress)
        except Exception as _e:  # noqa: BLE001
            progress(f"[igor] aux auto-detect skipped: {_e}")
    result = {"platform": platform, "root": str(root), "input": str(inp), "backup": backup,
              "device_info": {}, "secrets": {}, "apps": [], "messaging": []}
    # messaging apps — walk once for registry DBs (covers AppGroup + data/user/<N>)
    try:
        import shutil as _sh
        rootp = Path(root)
        def _items():
            for dp, _dn, fns in os.walk(root):
                for fn in fns:
                    fp = Path(dp) / fn
                    try:
                        rel = fp.relative_to(rootp).as_posix()
                    except ValueError:
                        rel = fp.as_posix()
                    try:
                        sz = fp.stat().st_size
                    except OSError:
                        sz = 0
                    yield (rel.lower(), rel, fp, sz)
        _mtmp = Path(tempfile.mkdtemp(prefix="igor_msg_"))
        result["messaging"] = _collect_messaging(_items(), lambda src, dest: (dest.parent.mkdir(parents=True, exist_ok=True), _sh.copy2(src, dest)),
                                                 _mtmp, platform, rootp.name + "\\", progress)
        _decrypt_messaging(result["messaging"], aux, platform, progress)
    except Exception as e:  # noqa: BLE001
        progress(f"[igor] messaging scan error: {e}")
    progress("[igor] recovering device identifiers…")
    try: result["device_info"] = deviceinfo.collect(root, platform)
    except Exception as e: progress(f"[igor] device info error: {e}")
    progress("[igor] locating keychain / keystore…")
    try: result["secrets"] = secrets.collect(root, platform)
    except Exception as e: progress(f"[igor] secrets error: {e}")
    try: result["credentials"] = credentials.collect(root, platform)
    except Exception as e: progress(f"[igor] credentials error: {e}")
    if aux:
        try:
            merged = secrets.parse_aux(aux, platform); result["secrets"].update(merged)
            kc = merged.get("keychain"); ks = merged.get("keystore")
            progress(f"[igor] aux parsed: {('keychain '+str(len(kc))+' entries') if kc else ''}{('keystore '+str(len(ks))+' blobs') if ks else ''}{merged.get('aux_error','')}")
        except Exception as e: progress(f"[igor] aux parse error: {e}")
    outp = Path(out) if out else None
    if outp: (outp / "export").mkdir(parents=True, exist_ok=True)

    if backup and platform == "ios":
        scan_ios_backup(root, catalog, result, outp, max_rows, max_media, copy, progress)
    elif platform == "android":
        # Android app sandboxes live under several possible roots across vendors / extraction tools.
        parents = []
        for needle in ("data/data", "data/user/0", "data/user_de/0", "data/misc_ce/0", "user/0"):
            parents += _find_roots(root, needle, 12)
        if not parents:
            parents = _find_roots(root, "data", 10)
        containers = {}
        for par in parents:
            try:
                for d in (par.iterdir() if par.exists() else []):
                    # a package folder looks like com.vendor.app (has at least one dot, no spaces)
                    if d.is_dir() and "." in d.name and " " not in d.name:
                        containers.setdefault(d.name, d)
            except OSError:
                continue
        progress(f"[igor] found {len(containers)} android package folders under {len(parents)} data root(s)")
        matched = 0
        for app in catalog:
            c = containers.get(app["id"])
            if not c: continue
            _collect(app, c, result, outp, max_rows, max_media, copy, progress)
            matched += 1
        if containers and not matched:
            progress(f"[igor] note: {len(containers)} packages present but none are in the poster catalog")
    elif platform == "ios":
        parents = _find_roots(root, "Containers/Data/Application", 10)
        guids = []
        for par in parents:
            for d in (par.iterdir() if par.exists() else []):
                if d.is_dir(): guids.append(d)
        progress(f"[igor] found {len(guids)} iOS app containers")
        # index signature filenames per app
        sig = []
        for app in catalog:
            names = [f["name"] for f in app["files"] if f["name"] and f["name"] != "*" and "*" not in f["name"]]
            sig.append((app, set(n.lower() for n in names)))
        for g in guids:
            fnames = set()
            for dp, _dn, fns in os.walk(g):
                for fn in fns: fnames.add(fn.lower())
            # best matching app by signature overlap
            best, score = None, 0
            for app, names in sig:
                if not names: continue
                s = len(names & fnames)
                if s > score: best, score = app, s
            if best and score:
                _collect(best, g, result, outp, max_rows, max_media, copy, progress, guid=g.name)
    if outp:
        (outp / "findings.json").write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
    return result

def _collect(app, container, result, outp, max_rows, max_media, copy, progress, guid=None):
    import shutil
    progress(f"[igor]  + {app['name']}  ({app['id']})  @ {container.name if guid is None else guid}")
    rec = {"name": app["name"], "id": app["id"], "platform": app["platform"],
           "store_url": app.get("store_url", ""), "container": str(container), "guid": guid, "artifacts": []}
    for entry in app["files"]:
        hits = _match_file(container, entry, limit=(max_media if entry["name"] in ("*",) or entry["type"].lower() in ("various", "jpg", "png") else 200))
        for fp in hits:
            try:
                info = extract_file(fp, entry["type"])
            except Exception as e:  # noqa: BLE001
                info = {"error": str(e)}
            art = {"catalog_path": entry["path"], "catalog_name": entry["name"], "type": entry["type"],
                   "file": str(fp), "rel": str(fp.relative_to(container)) if str(fp).startswith(str(container)) else str(fp), **info}
            if copy and outp:
                try:
                    dest = outp / "export" / app["name"] / (guid or "") / art["rel"]
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(fp, dest); art["exported"] = str(dest)
                except OSError:
                    pass
            rec["artifacts"].append(art)
    rec["artifact_count"] = len(rec["artifacts"])
    result["apps"].append(rec)

# ---------- iOS backup (logical) support ----------
def _backup_file_path(root: Path, file_id: str):
    cand = root / file_id[:2] / file_id
    if cand.exists(): return cand
    cand = root / file_id
    return cand if cand.exists() else None

def scan_ios_backup(root: Path, catalog, result, outp, max_rows, max_media, copy, progress):
    man = root / "Manifest.db"
    try:
        con = sqlite3.connect(f"file:{man.as_posix()}?mode=ro&immutable=1", uri=True)
        files = con.execute("SELECT fileID, domain, relativePath FROM Files WHERE domain LIKE 'AppDomain-%' AND relativePath<>''").fetchall()
        con.close()
    except sqlite3.Error as e:
        progress(f"[igor] Manifest.db error: {e}"); return
    dom = {}
    for fid, domain, rp in files:
        dom.setdefault(domain, []).append((fid, rp))
    progress(f"[igor] backup: {len(dom)} app domains in Manifest.db")
    sig = [(app, set(f["name"].lower() for f in app["files"] if f["name"] and "*" not in f["name"])) for app in catalog]
    for domain, flist in dom.items():
        bundleid = domain[len("AppDomain-"):]
        fnames = set(Path(rp).name.lower() for _, rp in flist)
        best, score = None, 0
        for app, names in sig:
            if names and len(names & fnames) > score: best, score = app, len(names & fnames)
        if not (best and score): continue
        rec = {"name": best["name"], "id": best["id"], "platform": "ios", "store_url": best.get("store_url", ""),
               "container": domain, "guid": bundleid, "artifacts": []}
        import shutil
        for entry in best["files"]:
            pathpart = _globize(entry.get("path") or "").strip("/").lower()
            rawname = (entry.get("name") or "").strip()
            namepart = "*" if (not rawname or rawname == "*") else _globize(rawname).lower()
            full = ((pathpart + "/" + namepart).strip("/") if pathpart else namepart)
            for fid, rp in flist:
                rpl = rp.lower().lstrip("/")
                if namepart != "*":
                    ok = fnmatch.fnmatch(rpl, full) or fnmatch.fnmatch(rpl, "*/" + full) \
                         or (fnmatch.fnmatch(Path(rp).name.lower(), namepart)
                             and ("*" in pathpart or not pathpart or ("/" + pathpart + "/") in ("/" + rpl)))
                else:
                    ok = ("*" in pathpart and fnmatch.fnmatch(rpl, full)) or \
                         (pathpart and ("/" + pathpart.replace("*", "") + "/").replace("//", "/") in ("/" + rpl + "/"))
                if not ok: continue
                fp = _backup_file_path(root, fid)
                if not fp: continue
                try: info = extract_file(fp, entry["type"])
                except Exception as e: info = {"error": str(e)}  # noqa: BLE001
                art = {"catalog_path": entry["path"], "catalog_name": entry["name"], "type": entry["type"],
                       "file": str(fp), "rel": rp, **info}
                if copy and outp:
                    try:
                        dest = outp / "export" / best["name"] / rp; dest.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(fp, dest); art["exported"] = str(dest)
                    except OSError: pass
                rec["artifacts"].append(art)
                if len(rec["artifacts"]) > 400: break
        rec["artifact_count"] = len(rec["artifacts"])
        if rec["artifact_count"]:
            progress(f"[igor]  + {best['name']}  ({bundleid})  {rec['artifact_count']} artifacts")
            result["apps"].append(rec)


# ================= archive-native scanning (large FFS zips/tars) =============
# Reads only catalog-relevant files directly from the archive index instead of
# extracting the whole thing — essential for 30-40 GB full-file-system zips.

_IOS_CONTAINER = re.compile(r"(?:^|/)containers/data/application/([^/]+)/(.*)$", re.I)
_AND_CONTAINER = re.compile(r"(?:^|/)data/(?:data|user/\d+|user_de/\d+)/([^/]+)/(.*)$", re.I)


def _is_sidecar(name):
    n = name.lower()
    return n.endswith(("-wal", "-shm", "-journal", ".db-wal", ".db-shm"))


def _canon_rank(relpath_lower):
    """Lower = more canonical. Prefer live app dirs over mirrors/backups/secondary users."""
    from . import messaging
    r = 0
    for bad in messaging._NOISE:
        if bad in relpath_lower:
            r += 10
    if "/user/0/" in relpath_lower or "/data/data/" in relpath_lower:
        r -= 2
    import re as _re
    m = _re.search(r"/user/(\d+)/", relpath_lower)
    if m and m.group(1) != "0":
        r += 3
    return r


def _decrypt_messaging(messaging, aux, platform, progress):
    """Decrypt SQLCipher-protected app DBs (Signal) in place using the app secret
    recovered from the Android Keystore / iOS Keychain export (`aux`). Replaces each
    encrypted source file with a plaintext copy so the normal parser can read it."""
    from . import sqlcipher, secrets
    if not aux:
        return
    try:
        smap = secrets.app_secrets(aux)
    except Exception as e:  # noqa: BLE001
        progress(f"[igor] keystore secret parse error: {e}"); return
    sig_key = secrets.signal_db_key(smap)
    for rec in messaging:
        if rec.get("encrypted") != "sqlcipher":
            continue
        key = sig_key if "signal" in rec.get("key", "") else None
        for s in rec.get("sources", []):
            f = s.get("file")
            if not f or not sqlcipher.looks_encrypted(f):
                continue
            if not key:
                s["decrypt"] = "encrypted — no key in keystore/keychain export"
                continue
            dest = f + ".plain"
            ok = False
            try:
                ok = sqlcipher.decrypt_file(f, dest, key, kdf_iter=1, hmac_algo="sha1", kdf_algo="sha1")
            except Exception as e:  # noqa: BLE001
                s["decrypt"] = f"decrypt error: {e}"
            if ok:
                s["file"] = dest
                s["decrypt"] = "decrypted with keystore secret (SQLCipher, kdf_iter=1, SHA1)"
                progress(f"[igor] decrypted {rec['name']} {s.get('db','')} via keystore secret")
            else:
                s["decrypt"] = "decrypt failed — wrong key or cipher settings"


def _collect_messaging(items, extractfn, tmproot, platform, src_prefix, progress):
    """items: iterable of (relpath_lower, relpath_norm, token, size). extractfn(token, destPath).
    Builds result['messaging']: one entry per detected chat app with its DB(s). Extracts
    -wal/-shm sidecars alongside (not listed), and dedupes identical DBs across the many
    mirror locations an Android FFS contains, keeping the most canonical path."""
    from . import messaging
    from pathlib import Path as _P
    msg = {}
    for low, n, tok, sz in items:
        if sz and sz > _MAX_DB_BYTES:
            continue
        e = messaging.match(low, platform)
        if not e:
            continue
        dest = tmproot / "msg" / n
        try:
            extractfn(tok, dest)
        except Exception:  # noqa: BLE001
            continue
        if _is_sidecar(n):
            continue                       # extracted next to its DB, but not a listed source
        sig = (_P(n).name.lower(), sz, _sha1(dest, cap=1_000_000))   # content signature
        rec = msg.setdefault(e["key"], {"key": e["key"], "name": e["name"], "icon": e["icon"],
                                        "color": e["color"], "platform": platform,
                                        "package": e.get("package") or e.get("bundle", ""),
                                        "parser": e.get("parser"), "encrypted": e.get("encrypted"),
                                        "roles": e.get("roles"), "alt_roles": e.get("alt_roles"),
                                        "_bysig": {}})
        cand = {"file": str(dest), "rel": n, "source_path": src_prefix + n.replace("/", "\\"),
                "db": _P(n).name, "_rank": _canon_rank(low)}
        prev = rec["_bysig"].get(sig)
        if prev is None or cand["_rank"] < prev["_rank"]:
            rec["_bysig"][sig] = cand
    out = []
    for rec in msg.values():
        srcs = sorted(rec.pop("_bysig").values(), key=lambda s: (s["_rank"], s["source_path"]))
        for s in srcs:
            s.pop("_rank", None)
        rec["sources"] = srcs
        out.append(rec)
    if out:
        progress(f"[igor] messaging apps located: {', '.join(sorted(set(a['name'] for a in out)))}")
    return out

# curated files Igor needs for device identity + credential stores (basename / path hints)
_IOS_SYS_HINTS = ("lockdown/data_ark.plist", "com.apple.commcenter.plist",
                  "com.apple.commcenter.device_specific_nobackup.plist",
                  "systemconfiguration/preferences.plist", "mobilemeaccounts.plist",
                  "accounts3.sqlite", "com.apple.mobilegestalt.plist", "keychain-2.db",
                  "com.apple.locationd.plist", "com.apple.purplebuddy.plist",
                  ".globalpreferences.plist", "com.apple.appleaccount")
_AND_SYS_HINTS = ("build.prop", "settings.db", "settings_global.db", "settings_secure.db",
                  "settings_system.db", "accounts_ce.db", "accounts_de.db", "accounts.db",
                  "telephony.db", "/misc/keystore/", "settings_secure.xml",
                  "settings_ssaid.xml", "/bluedroid/", "persist.sys.timezone",
                  "kidd.xml")

_MAX_DB_BYTES = 600 * 1024 * 1024      # never read a "db/plist/xml" bigger than this
_MAX_MEDIA_BYTES = 80 * 1024 * 1024    # per media/other file cap


class _Zip:
    def __init__(self, path):
        self.z = zipfile.ZipFile(path)
        self.infos = self.z.infolist()
    def names(self):
        return [(i.filename.replace("\\", "/").lstrip("/"), i.filename, i.file_size)
                for i in self.infos if not i.is_dir()]
    def extract(self, member, dest):
        dest.parent.mkdir(parents=True, exist_ok=True)
        with self.z.open(member) as src, open(dest, "wb") as out:
            while True:
                b = src.read(1 << 20)
                if not b: break
                out.write(b)
    def close(self):
        self.z.close()


class _Tar:
    def __init__(self, path):
        self.t = tarfile.open(path)
        self.members = [m for m in self.t.getmembers() if m.isfile()]
    def names(self):
        return [(m.name.replace("\\", "/").lstrip("/"), m.name, m.size) for m in self.members]
    def extract(self, member, dest):
        dest.parent.mkdir(parents=True, exist_ok=True)
        src = self.t.extractfile(member)
        if src is None: return
        with open(dest, "wb") as out:
            while True:
                b = src.read(1 << 20)
                if not b: break
                out.write(b)
    def close(self):
        self.t.close()


def _detect_platform_names(norm_names):
    ios = and_ = 0
    for n in norm_names:
        if "containers/data/application/" in n or "private/var/mobile/" in n:
            ios += 1
            if ios > 50: return "ios"
        elif n.startswith("data/data/") or "/data/data/" in n or "data/user/0/" in n:
            and_ += 1
            if and_ > 50: return "android"
    return "ios" if ios >= and_ else "android"


def _match_rels(rels_lower, entry, limit):
    """Match a catalog entry against container-relative lowercased posix paths."""
    pathpart = _globize(entry.get("path") or "").strip("/").lower()
    rawname = (entry.get("name") or "").strip()
    namepart = "*" if (not rawname or rawname == "*") else _globize(rawname).lower()
    pattern = (pathpart + "/" + namepart).strip("/") if pathpart else namepart
    hits = []
    for rel in rels_lower:
        base = rel.rsplit("/", 1)[-1]
        name_ok = namepart != "*" and fnmatch.fnmatch(base, namepart)
        path_ok = (not pathpart) or ("*" not in pathpart and ("/" + pathpart + "/") in ("/" + rel + "/"))
        if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(rel, "*/" + pattern) or (name_ok and path_ok):
            hits.append(rel)
            if len(hits) >= limit:
                break
    return hits


def scan_archive(path, kind, platform, out, max_rows, max_media, copy, progress, aux=None):
    import shutil
    arc = _Zip(path) if kind == "zip" else _Tar(path)
    try:
        allnames = arc.names()           # [(norm_lowerpreserve, member, size)]
    except Exception as e:               # noqa: BLE001
        arc.close(); raise
    progress(f"[igor] archive opened: {len(allnames)} entries ({path.name})")
    norm = [(n.lower(), n, m, sz) for (n, m, sz) in allnames]  # (lower, norm, member, size)
    platform = platform or _detect_platform_names([x[0] for x in norm])
    catalog = load_catalog(platform)
    progress(f"[igor] platform={platform} (archive)  catalog apps={len(catalog)}")
    tmproot = Path(tempfile.mkdtemp(prefix="igor_arc_"))
    if aux is None:
        try:
            aux = _autodetect_archive_aux(path, norm, arc, platform, tmproot, progress)
        except Exception as _e:  # noqa: BLE001
            progress(f"[igor] aux auto-detect skipped: {_e}")
    result = {"platform": platform, "root": str(path), "input": str(path), "backup": False,
              "archive": True, "device_info": {}, "secrets": {}, "apps": []}
    outp = Path(out) if out else None
    if outp: (outp / "export").mkdir(parents=True, exist_ok=True)

    # ---- group members by container ----
    rx = _IOS_CONTAINER if platform == "ios" else _AND_CONTAINER
    containers = {}       # key -> list of (rel_lower, member, size)
    basenames = {}        # key -> set(basename_lower)   (for iOS signature match)
    for low, n, member, sz in norm:
        m = rx.search(n)
        if not m:
            continue
        key, rel = m.group(1), m.group(2)
        if not rel:
            continue
        rl = rel.lower()
        containers.setdefault(key, []).append((rl, member, sz))
        basenames.setdefault(key, set()).add(rl.rsplit("/", 1)[-1])
    progress(f"[igor] {len(containers)} app containers in archive")

    # ---- match apps ----
    def do_app(app, key, files):
        rec = {"name": app["name"], "id": app["id"], "platform": platform,
               "store_url": app.get("store_url", ""), "container": key,
               "guid": key if platform == "ios" else None, "artifacts": []}
        rels_lower = [f[0] for f in files]
        member_by_rel = {f[0]: (f[1], f[2]) for f in files}
        for entry in app["files"]:
            is_media = (entry.get("name") in ("*", None)) or (entry.get("type", "").lower() in ("various", "jpg", "png", "jpeg", "media"))
            lim = max_media if is_media else 300
            for rel in _match_rels(rels_lower, entry, lim):
                member, sz = member_by_rel[rel]
                cap = _MAX_MEDIA_BYTES if is_media else _MAX_DB_BYTES
                if sz and sz > cap:
                    continue
                dest = tmproot / "apps" / key / rel
                try:
                    arc.extract(member, dest)
                    info = extract_file(dest, entry["type"])
                except Exception as e:   # noqa: BLE001
                    info = {"error": str(e)}
                art = {"catalog_path": entry["path"], "catalog_name": entry["name"],
                       "type": entry["type"], "file": str(dest), "rel": rel, **info}
                if copy and outp:
                    try:
                        d2 = outp / "export" / app["name"] / key / rel
                        d2.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(dest, d2); art["exported"] = str(d2)
                    except OSError: pass
                rec["artifacts"].append(art)
        rec["artifact_count"] = len(rec["artifacts"])
        if rec["artifact_count"]:
            progress(f"[igor]  + {app['name']}  ({key})  {rec['artifact_count']} artifacts")
            result["apps"].append(rec)

    if platform == "android":
        for app in catalog:
            if app["id"] in containers:
                do_app(app, app["id"], containers[app["id"]])
    else:  # ios: signature-match each GUID container to best catalog app
        sig = [(app, set(f["name"].lower() for f in app["files"] if f["name"] and "*" not in f["name"] and "<" not in f["name"]))
               for app in catalog]
        for key, files in containers.items():
            bset = basenames.get(key, set())
            best, score = None, 0
            for app, names in sig:
                if not names: continue
                s = len(names & bset)
                if s > score: best, score = app, s
            if best and score:
                do_app(best, key, files)

    # ---- messaging apps (registry-driven; catches AppGroup + data/user/<N>) ----
    result["messaging"] = _collect_messaging(
        ((low, n, member, sz) for (low, n, member, sz) in norm),
        arc.extract, tmproot, platform, Path(path).name + "\\", progress)
    _decrypt_messaging(result["messaging"], aux, platform, progress)

    # ---- device identity + credential stores (curated extraction) ----
    hints = _IOS_SYS_HINTS if platform == "ios" else _AND_SYS_HINTS
    sysroot = tmproot / "sys"
    n_sys = 0
    for low, n, member, sz in norm:
        if n_sys > 400:
            break
        if sz and sz > _MAX_DB_BYTES:
            continue
        if any(h in low for h in hints):
            try:
                arc.extract(member, sysroot / n); n_sys += 1
            except Exception:  # noqa: BLE001
                pass
    progress(f"[igor] extracted {n_sys} device/credential files for analysis")
    try: result["device_info"] = deviceinfo.collect(sysroot, platform)
    except Exception as e: progress(f"[igor] device info error: {e}")
    try: result["secrets"] = secrets.collect(sysroot, platform)
    except Exception as e: progress(f"[igor] secrets error: {e}")
    try: result["credentials"] = credentials.collect(sysroot, platform)
    except Exception as e: progress(f"[igor] credentials error: {e}")
    if aux:
        try:
            merged = secrets.parse_aux(aux, platform); result["secrets"].update(merged)
            kc = merged.get("keychain"); ks = merged.get("keystore")
            progress(f"[igor] aux parsed: {('keychain '+str(len(kc))+' entries') if kc else ''}{('keystore '+str(len(ks))+' blobs') if ks else ''}{merged.get('aux_error','')}")
        except Exception as e: progress(f"[igor] aux parse error: {e}")

    arc.close()
    if outp:
        (outp / "findings.json").write_text(json.dumps(result, indent=1, default=str), encoding="utf-8")
    hit = sum(1 for a in result["apps"] if a["artifact_count"])
    progress(f"[igor] archive scan complete — {hit} apps, "
             f"{sum(a['artifact_count'] for a in result['apps'])} artifacts (no full extraction)")
    return result
