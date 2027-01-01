"""Connections (entities linked across artifacts) and AI Investigation (plain-language questions answered by the local
model from the case's own records, with citations)."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import urllib.request
from collections import Counter, defaultdict

from . import localai

EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\b")
URL = re.compile(r"\bhttps?://([A-Za-z0-9.-]{3,253})(?::\d+)?[^\s\"'<>]*", re.I)
IPV4 = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
PHONE = re.compile(r"(?<![\w.:/-])(\+?\d[\d ().-]{7,17}\d)(?![\w.:/-])")
PHONE_COL = re.compile(r"(phone|number|handle|address|contact|from|to\b|sender|recipient|participant|caller|callee|remote|msisdn)", re.I)
SKIP_TOOLS = {"inventory", "tsk", "sleuthkit", "exif", "clip", "iped"}
# Strong identifiers matched for EVERY tool (incl. the ones in SKIP_TOOLS) so that file-system and
# registry findings can corroborate the richer parsers. SKIP_TOOLS still suppresses the noise-prone
# e-mail/URL/IP/phone/account extraction for those tools.
HASH = re.compile(r"\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{32}\b")
MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
SID = re.compile(r"\bS-1-5-21(?:-\d{1,12}){4}\b")
SERIAL_COL = re.compile(r"(serial|iserial|volume ?serial|device ?id|\budid\b|\bimei\b|\biccid\b|usbstor)", re.I)
_SERIAL_OK = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:&-]{2,62}")
MODEL_COL = re.compile(r"(\bmake\b|manufacturer|\bmodel\b|device[ _]?model|phone[ _]?model|hardware[ _]?model|product[ _]?name)", re.I)
APPID = re.compile(r"\b((?:com|net|org|io|co|app|me|tv|dev|ai|mobi|group)\.[A-Za-z0-9_]{1,40}(?:\.[A-Za-z0-9_]{1,40})+)\b")
# app / bundle identifiers (reverse-DNS). Catches Android data/data/<pkg> paths and iOS bundle refs,
# so "which apps did multiple tools find data for" corroborates. Exact strings => no false domains.
_MODEL_SKIP = {"", "-", "n/a", "na", "none", "null", "unknown", "other"}
MEDIA_EXT = {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".heif", ".tif", ".tiff",
             ".avif", ".dng", ".jp2", ".mp4", ".mov", ".m4v", ".3gp", ".3g2", ".avi", ".mkv", ".webm",
             ".wmv", ".mpg", ".mpeg", ".m4a", ".mp3", ".aac", ".amr", ".wav", ".opus", ".flac", ".ogg",
             ".caf", ".aif", ".aiff"}


def _media_key(sv: str):
    """Normalize a media-file path to a cross-tool key: parent folder + filename, lowercased.
    The same picture/video then corroborates across tools even when they record different
    storage-root prefixes for it (e.g. /storage/emulated/0/... vs Dump/data/media/0/..., or
    /private/var/mobile/Media/...). Returns None when the value is not a media-file path."""
    s = sv.strip().replace("\\", "/")
    if "/" not in s or len(s) > 512 or "\n" in s:
        return None
    s = s.lower().split("?")[0].split("#")[0]
    if s.startswith("file://"):
        s = s[7:]
    segs = [x for x in s.split("/") if x and x not in (".", "..")]
    if len(segs) < 2 or os.path.splitext(segs[-1])[1] not in MEDIA_EXT:
        return None
    return segs[-2] + "/" + segs[-1]


CORRO_JOB = -1   # synthetic job id for the project-wide corroboration table
SCHEMA = """
CREATE TABLE IF NOT EXISTS entities (id INTEGER PRIMARY KEY, value TEXT, type TEXT, count INTEGER, UNIQUE(value, type));
CREATE TABLE IF NOT EXISTS entity_refs (eid INTEGER, tid INTEGER, rid INTEGER);
CREATE INDEX IF NOT EXISTS ix_eref_e ON entity_refs(eid);
CREATE INDEX IF NOT EXISTS ix_eref_r ON entity_refs(tid, rid);
CREATE TABLE IF NOT EXISTS ai_chat (id INTEGER PRIMARY KEY, ts TEXT, question TEXT, answer TEXT, cites TEXT, model TEXT);
"""


def _norm_phone(s: str) -> str | None:
    d = re.sub(r"\D", "", s)
    if not 10 <= len(d) <= 15:
        return None
    if re.fullmatch(r"(19|20)\d{8,12}", d) and not s.strip().startswith("+"):     # looks like a timestamp
        return None
    if len(set(d)) <= 2:
        return None
    return ("+" if s.strip().startswith("+") else "") + d


def build(store, log) -> dict:
    with store.lock:
        store.db.executescript(SCHEMA)
        store.db.execute("DELETE FROM entity_refs")
        store.db.execute("DELETE FROM entities")
        tables = [dict(r) for r in store.db.execute("SELECT id, tbl, tool, name, columns FROM tables")]
    ids: dict = {}
    counts = Counter()
    refs = []
    for t in tables:
        noisy = t["tool"] in SKIP_TOOLS
        cols = json.loads(t["columns"] or "[]")
        with store.lock:
            rows = store.db.execute(f'SELECT * FROM "{t["tbl"]}" LIMIT 100000').fetchall()
        for r in rows:
            rid = r[0]
            found = set()
            for c, v in zip(cols, list(r)[1:]):
                if v is None or isinstance(v, (int, float)) and not PHONE_COL.search(c):
                    continue
                sv = str(v)
                if len(sv) > 20000:
                    sv = sv[:20000]
                # strong identifiers - every tool, so Sleuth Kit / inventory can corroborate too
                for m in HASH.findall(sv):
                    found.add((m.lower(), "file hash"))
                for m in MAC.findall(sv):
                    found.add((m.lower().replace("-", ":"), "MAC address"))
                for m in SID.findall(sv):
                    found.add((m.upper(), "Windows SID"))
                mk = _media_key(sv)
                if mk:
                    found.add((mk, "media file"))
                if "." in sv:
                    for m in APPID.findall(sv):
                        a = m.lower()
                        if 6 <= len(a) <= 120 and a not in _MODEL_SKIP:
                            found.add((a, "app"))
                svs = sv.strip()
                if SERIAL_COL.search(c) and 3 < len(svs) < 64 and _SERIAL_OK.fullmatch(svs):
                    found.add((svs.lower(), "serial"))
                if MODEL_COL.search(c) and 1 < len(svs) < 60 and not svs.isdigit() \
                        and svs.lower() not in _MODEL_SKIP:
                    found.add((svs.lower(), "device make/model"))
                if noisy:
                    continue
                for m in EMAIL.findall(sv):
                    found.add((m.lower(), "e-mail"))
                for m in URL.findall(sv):
                    dom = m.lower().lstrip("www.") if m.lower().startswith("www.") else m.lower()
                    if "." in dom:
                        found.add((dom, "web domain"))
                for m in IPV4.findall(sv):
                    if not m.startswith(("0.", "127.", "255.")) and m != "1.0.0.0":
                        found.add((m, "IP address"))
                if PHONE_COL.search(c) or "+" in sv[:3]:
                    for m in PHONE.findall(sv):
                        n = _norm_phone(m)
                        if n:
                            found.add((n, "phone number"))
                if re.search(r"(account|user ?name|user id|screen ?name|handle)", c, re.I) and 2 < len(sv) < 80 \
                        and not EMAIL.search(sv) and not sv.isdigit():
                    found.add((sv.strip().lower(), "account"))
            for key in found:
                if key not in ids:
                    ids[key] = len(ids) + 1
                counts[key] += 1
                refs.append((ids[key], t["id"], rid))
        log.write(f"  {t['name']}: {len(rows)} rows\n")
    with store.lock:
        store.db.executemany("INSERT INTO entities(id,value,type,count) VALUES(?,?,?,?)",
                             [(i, k[0], k[1], counts[k]) for k, i in ids.items()])
        store.db.executemany("INSERT INTO entity_refs VALUES(?,?,?)", refs)
    by_type = Counter(k[1] for k in ids)
    log.write(f"Connections: {len(ids)} entities ({', '.join(f'{v} {k}' for k, v in by_type.items())}), {len(refs)} references\n")
    # cross-tool corroboration: values independently reported by 2+ tools, surfaced as a results table
    store.forget_job(CORRO_JOB)
    corro = corroborations(store, 2, 5000)
    if corro:
        rows = [{"Value": c["value"], "Type": c["type"], "# Tools": c["tools"],
                 "Tools": (c["tool_list"] or "").replace(",", ", "), "# Records": c["refs"]} for c in corro]
        store.add_table(job=CORRO_JOB, evidence="", tool="corroboration", category="Corroboration",
                        name="Cross-tool corroboration",
                        columns=["Value", "Type", "# Tools", "Tools", "# Records"], rows=rows,
                        group="Corroboration", timeline=False)
    log.write(f"Corroboration: {len(corro)} value(s) found by 2+ tools\n")
    return {"entities": len(ids), "refs": len(refs), "corroborated": len(corro)}


def corroborations(store, min_tools: int = 2, limit: int = 1000) -> list[dict]:
    """Values (hashes, serials, IPs, accounts, ...) that 2+ DIFFERENT tools independently reported -
    the cross-tool validation count. Build Connections first to populate the entity index."""
    with store.lock:
        store.db.executescript(SCHEMA)
        rows = store.db.execute(
            "SELECT e.id, e.value, e.type, COUNT(DISTINCT m.tool) AS tools, "
            "GROUP_CONCAT(DISTINCT m.tool) AS tool_list, COUNT(*) AS refs "
            "FROM entities e JOIN entity_refs r ON r.eid=e.id JOIN tables m ON m.id=r.tid "
            "GROUP BY e.id HAVING COUNT(DISTINCT m.tool) >= ? ORDER BY tools DESC, refs DESC LIMIT ?",
            (min_tools, limit)).fetchall()
    return [dict(r) for r in rows]


def entities(store, typ="", q="", limit=500) -> list[dict]:
    with store.lock:
        store.db.executescript(SCHEMA)
        w, a = "1=1", []
        if typ:
            w += " AND type=?"; a.append(typ)
        if q:
            w += " AND value LIKE ?"; a.append(f"%{q.lower()}%")
        return [dict(r) for r in store.db.execute(f"SELECT * FROM entities WHERE {w} ORDER BY count DESC LIMIT ?", a + [limit])]


def entity(store, eid: int) -> dict:
    with store.lock:
        e = dict(store.db.execute("SELECT * FROM entities WHERE id=?", (eid,)).fetchone())
        srcs = [dict(r) for r in store.db.execute(
            "SELECT m.id AS tid, m.name, m.tool, m.evidence, COUNT(*) AS n FROM entity_refs r JOIN tables m ON m.id=r.tid "
            "WHERE r.eid=? GROUP BY m.id ORDER BY n DESC", (eid,))]
        links = [dict(r) for r in store.db.execute(
            "SELECT e2.id, e2.value, e2.type, COUNT(*) AS n FROM entity_refs a JOIN entity_refs b ON a.tid=b.tid AND a.rid=b.rid "
            "AND b.eid!=a.eid JOIN entities e2 ON e2.id=b.eid WHERE a.eid=? GROUP BY e2.id ORDER BY n DESC LIMIT 60", (eid,))]
        evs = sorted({s["evidence"] for s in srcs if s["evidence"]})
    return {"entity": e, "sources": srcs, "links": links, "evidence": evs}


def shared(store, a: int, b: int, limit=100) -> list[dict]:
    with store.lock:
        pairs = store.db.execute("SELECT x.tid, x.rid FROM entity_refs x JOIN entity_refs y ON x.tid=y.tid AND x.rid=y.rid "
                                 "WHERE x.eid=? AND y.eid=? LIMIT ?", (a, b, limit)).fetchall()
    out = []
    for tid, rid in pairs:
        r = store.row(tid, rid)
        if r:
            out.append({"tid": tid, "rid": rid, "artifact": r["meta"]["name"], "evidence": r["meta"]["evidence"],
                        "values": {k: v for k, v in r["values"].items() if v not in (None, "")}})
    return out


# ---------------------------------------------------------------------------------------- AI Investigation
STOP = set("the a an and or of to in on at for with by from is are was were be been what who when where which how did does do "
           "any all this that these those there their about into than then them they he she it his her its i you we our me my "
           "can could would should show find list tell give case evidence phone device please".split())


def _exif_context(store, words, limit=10):
    """Camera EXIF (make/model/software, e.g. Model "Ray-Ban Meta Smart Glasses") is not in the artifact
    DB - it lives in the file catalog\'s media_exif table. Pull rows whose make/model/software match the
    question so "photos taken with <device>" reaches the real camera metadata, with the file path."""
    import sqlite3 as _sq
    try:
        catp = store.path.parent / "catalog.db"
    except Exception:  # noqa: BLE001
        return []
    if not words or not catp.exists():
        return []
    try:
        cx = _sq.connect(f"file:{catp}?mode=ro", uri=True, timeout=15)
        cx.row_factory = _sq.Row
        if not cx.execute("SELECT 1 FROM sqlite_master WHERE type=\'table\' AND name=\'media_exif\'").fetchone():
            cx.close(); return []
        cols = ("make", "model", "software")
        clause = " OR ".join(f"{c} LIKE ?" for _w in words for c in cols)
        qa = [f"%{w}%" for w in words for _c in cols]
        out, seen = [], set()
        for r in cx.execute(f"SELECT ev, path, make, model, software, taken FROM media_exif WHERE {clause} LIMIT ?",
                            qa + [limit * 4]):
            if r["path"] in seen:
                continue
            seen.add(r["path"])
            vals = {k: r[k] for k in ("path", "make", "model", "software", "taken") if r[k] not in (None, "")}
            if not any(k in vals for k in ("make", "model", "software")):
                continue
            out.append({"tid": 0, "rid": 0, "artifact": "Photo EXIF \u2014 camera make/model",
                        "evidence": r["ev"] or "", "tool": "exif", "values": vals})
            if len(out) >= limit:
                break
        cx.close()
        return out
    except Exception:  # noqa: BLE001
        return []


def _context(store, question: str, k=25, per_artifact=3) -> list[dict]:
    words = [w for w in re.findall(r"[\w@.+-]{3,}", question.lower()) if w not in STOP][:12]
    if not words:
        return []
    q = " OR ".join('"' + w.replace('"', "") + '"' for w in words)
    # Fetch a WIDE candidate pool so a single high-volume artifact (e.g. SwiftKey term sequences)
    # can't crowd the real evidence out of the top hits before we diversify.
    cand = max(k * 8, 200)
    with store.lock:
        try:
            hits = store.db.execute("SELECT tid, rid FROM fts WHERE fts MATCH ? ORDER BY rank LIMIT ?", (q, cand)).fetchall()
        except Exception:  # noqa: BLE001
            hits = store.db.execute("SELECT tid, rid FROM fts WHERE " + " OR ".join("body LIKE ?" for _ in words) + " LIMIT ?",
                                    [f"%{w}%" for w in words] + [cand]).fetchall()
    # Pass 1: keep rank order but cap each artifact/table (per_artifact) so the context spans many
    # artifacts instead of 25 rows of one. Pass 2: if that left us short, top up with the best leftovers
    # (so a question whose only real evidence is one artifact still gets a full context).
    out, overflow, seen, per = [], [], set(), {}
    for tid, rid in hits:
        if (tid, rid) in seen:
            continue
        seen.add((tid, rid))
        r = store.row(int(tid), int(rid))
        if not r:
            continue
        vals = {kk: (str(v)[:300]) for kk, v in r["values"].items() if v not in (None, "")}
        rec = {"tid": int(tid), "rid": int(rid), "artifact": r["meta"]["name"],
               "evidence": r["meta"]["evidence"], "tool": r["meta"]["tool"], "values": vals}
        if per.get(tid, 0) < per_artifact:
            per[tid] = per.get(tid, 0) + 1
            out.append(rec)
            if len(out) >= k:
                break
        else:
            overflow.append(rec)
    if len(out) < k:
        for rec in overflow:
            out.append(rec)
            if len(out) >= k:
                break
    # Prepend camera EXIF matches (make/model/software) so device/camera questions reach the real photo
    # metadata and the model cites it first; these come from the file catalog, not the artifact DB.
    out = (_exif_context(store, words) + out)[:k]
    for i, rec in enumerate(out):
        rec["n"] = i + 1
    return out


SYSTEM = ("You are assisting a digital forensic examiner. Answer ONLY from the numbered case records provided. "
          "Cite every statement with the record numbers in square brackets, e.g. [3] or [2][5]. If the records don't "
          "answer the question, say so plainly and suggest what to search for. Never invent facts, names, times or "
          "records. Be concise and neutral; results are leads for the examiner to verify.")


def ask(store, question: str, stats: dict | None = None) -> dict:
    c = localai.cfg()
    t = localai.test()
    if not t.get("models"):
        raise RuntimeError(t.get("error") or "Ollama isn't reachable. Install it from ollama.com, start it, then try again.")
    c["model"] = t.get("resolved_model") or c["model"]
    ctx = _context(store, question)
    recs = "\n".join(f"[{r['n']}] {r['artifact']} ({r['evidence']}, {r['tool']}): " +
                     "; ".join(f"{k}={v}" for k, v in list(r["values"].items())[:14]) for r in ctx) or "(no matching records)"
    recs = recs[:18000]  # keep the prompt within the local model\'s context window (gemma3:4b etc.) so Ollama
    #                        does not 400 with "prompt is longer than the context length"
    summary = json.dumps(stats or {}, default=str)[:1500]
    msgs = [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": f"Case overview: {summary}\n\nCase records:\n{recs}\n\nQuestion: {question}"}]
    payload = {"model": c["model"], "messages": msgs, "stream": False, "think": False,
               "options": {"temperature": 0.1, "num_ctx": 8192}}
    req = urllib.request.Request(c["url"] + "/api/chat", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=600) as r:
        msg = json.loads(r.read().decode("utf-8")).get("message", {}) or {}
    ans = (msg.get("content") or "").strip()
    # Thinking models (qwen3, etc.) may still emit an inline <think>...</think> block — drop it so the
    # examiner sees only the answer. If 'think:false' left content empty, fall back to the reasoning text.
    ans = re.sub(r"(?is)<think>.*?</think>\s*", "", ans).strip()
    if not ans and msg.get("thinking"):
        ans = msg["thinking"].strip()
    cited = sorted({int(x) for x in re.findall(r"\[(\d{1,3})\]", ans)})
    valid = {r["n"] for r in ctx}
    cites = [{**r, "cited": r["n"] in cited} for r in ctx]
    unverified = [n for n in cited if n not in valid]
    with store.lock:
        store.db.executescript(SCHEMA)
        store.db.execute("INSERT INTO ai_chat(ts,question,answer,cites,model) VALUES(?,?,?,?,?)",
                         (dt.datetime.now().isoformat(timespec="seconds"), question, ans,
                          json.dumps({"cites": cites, "unverified": unverified}), c["model"]))
    return {"answer": ans, "cites": cites, "unverified": unverified, "model": c["model"]}


def history(store) -> list[dict]:
    with store.lock:
        store.db.executescript(SCHEMA)
        rows = [dict(r) for r in store.db.execute("SELECT * FROM ai_chat ORDER BY id")]
    for r in rows:
        d = json.loads(r.pop("cites") or "{}")
        r["cites"], r["unverified"] = d.get("cites", []), d.get("unverified", [])
    return rows
