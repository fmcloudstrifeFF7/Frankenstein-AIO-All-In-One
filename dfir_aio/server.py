"""Local web server behind the desktop window. Listens on 127.0.0.1 only and requires a
per-launch secret cookie, so other websites/programs can't drive it."""
from __future__ import annotations

import csv
import io
import json
import os
import secrets
import subprocess
import sys
import threading
from pathlib import Path

from flask import Flask, abort, jsonify, make_response, request, send_file, send_from_directory

from .core import acquire, modules, report, tools
from .core.case import Case
from .core.config import APP_NAME, APP_VERSION, IS_WINDOWS, WEB_DIR, settings, data_dir
from .core.detect import TYPES, detect
from .core.hashing import hash_evidence_step
from .core.jobs import Job, Step, runner
from .core.config import MODULES_DIR

TOKEN = secrets.token_urlsafe(24)
app = Flask(__name__, static_folder=None)
app.config["JSON_SORT_KEYS"] = False

STATE = {"case": None}
NOWIN = 0x08000000 if IS_WINDOWS else 0


def case() -> Case:
    c = STATE["case"]
    if not c:
        abort(make_response(jsonify(error="Open or create a case first."), 400))
    return c


def err(msg, code=400):
    return make_response(jsonify(error=str(msg)), code)


@app.before_request
def guard():
    if request.path in ("/", "/favicon.ico") or request.path.startswith("/static/"):
        return None
    if request.cookies.get("aio_token") != TOKEN:
        return err("unauthorised", 403)
    return None


@app.errorhandler(Exception)
def on_error(e):
    from werkzeug.exceptions import HTTPException
    if isinstance(e, HTTPException):
        return e
    import traceback
    traceback.print_exc()
    return err(e, 500)


# ---------------- static UI ----------------

@app.get("/")
def index():
    html = (WEB_DIR / "index.html").read_text("utf-8").replace("{{APP_NAME}}", APP_NAME).replace("{{VERSION}}", APP_VERSION)
    r = make_response(html)
    r.set_cookie("aio_token", TOKEN, httponly=True, samesite="Strict")
    r.headers["Cache-Control"] = "no-store"
    return r


@app.get("/static/<path:p>")
def static_files(p):
    return send_from_directory(WEB_DIR, p, max_age=0)


@app.get("/case/<path:rel>")
def case_file(rel):
    """Serve files from inside the open case (tool reports, thumbnails)."""
    c = case()
    p = (c.root / rel).resolve()
    if not c.contains(p) or not p.is_file():
        abort(404)
    return send_file(p, max_age=0)


@app.get("/evfile")
def evidence_file():
    """Serve a file from an evidence folder (preview of media referenced by results)."""
    c = case()
    p = Path(request.args.get("path", "")).resolve()
    allowed = any(_inside(p, Path(e["path"])) for e in c.evidence_list()) or c.contains(p)
    if not allowed or not p.is_file():
        abort(404)
    return send_file(p, max_age=0)


def _inside(p: Path, root: Path) -> bool:
    try:
        p.relative_to(root.resolve())
        return True
    except ValueError:
        return False


# ---------------- app / case ----------------

@app.get("/api/state")
def state():
    c = STATE["case"]
    return jsonify(app=APP_NAME, version=APP_VERSION, settings=settings.data, case=c.info() if c else None,
                   types=TYPES, admin=acquire.is_admin(), windows=IS_WINDOWS, data_dir=str(data_dir()))


@app.post("/api/settings")
def save_settings():
    settings.update(request.json or {})
    return jsonify(ok=True, settings=settings.data)


def _open_case(c: Case):
    if STATE["case"]:
        STATE["case"].close()
    c.mark_interrupted_jobs()
    STATE["case"] = c
    runner.case = c
    settings.add_recent(str(c.root))
    from .review_api import import_pending_async
    import_pending_async(c)


@app.post("/api/case/new")
def case_new():
    b = request.json or {}
    if not (b.get("name") or b.get("number")):
        return err("Give the case a name or number.")
    examiner = b.get("examiner") or settings.get("examiner")
    if b.get("examiner"):
        settings.update({"examiner": b["examiner"]})
    c = Case.create(Path(b.get("root") or settings.get("cases_root")), b.get("name", ""), b.get("number", ""),
                    examiner, b.get("description", ""), b.get("agency", settings.get("agency")))
    _open_case(c)
    return jsonify(case=c.info())


@app.post("/api/case/open")
def case_open():
    c = Case.open(Path((request.json or {}).get("path", "")))
    _open_case(c)
    return jsonify(case=c.info())


@app.get("/api/case/recent")
def case_recent():
    out = []
    for p in settings.get("recent_cases"):
        db = Path(p) / "case.db"
        if db.exists():
            out.append({"path": p, "name": Path(p).name})
    return jsonify(cases=out)


@app.post("/api/case/close")
def case_close():
    if STATE["case"]:
        STATE["case"].log("CASE CLOSED")
        STATE["case"].close()
    STATE["case"] = None
    runner.case = None
    return jsonify(ok=True)


@app.get("/api/custody")
def custody():
    c = case()
    ok, bad = c.verify_custody()
    return jsonify(entries=c.custody(1000), intact=ok, broken_at=bad)


@app.post("/api/report")
def make_report():
    p = report.build(case())
    return jsonify(path=str(p), url="/case/" + p.relative_to(case().root).as_posix())


# ---------------- evidence ----------------

@app.get("/api/detect")
def api_detect():
    return jsonify(detect(request.args["path"]))


@app.get("/api/evidence")
def evidence_list():
    return jsonify(evidence=case().evidence_list())


@app.post("/api/evidence/add")
def evidence_add():
    c = case()
    b = request.json or {}
    path = (b.get("path") or "").strip().strip('"')
    if not path or not Path(path).exists():
        return err("That path doesn't exist.")
    info = detect(path)
    etype = b.get("type") or info["type"]
    from .core.detect import leapp_input_type
    details = {"leapp_type": leapp_input_type(etype, info["kind"]), "label": TYPES.get(etype, etype),
               **info.get("details", {})}
    e = c.add_evidence(info["path"], etype, info["kind"], name=b.get("name") or "", size=info["size"],
                       details=details, notes=b.get("notes", ""))
    if b.get("hash", True):
        _queue_hash(c, e)
    try:                                   # file system listing + file hashes, automatically for every source
        from .core import processing
        processing.auto_catalog(c, e)
    except Exception as ex:  # noqa: BLE001
        print(f"[auto catalog] {ex}", flush=True)
    return jsonify(evidence=e)


def _queue_hash(c: Case, e: dict) -> int:
    job = Job(f"Hash {e['id']} {e['name']}", "hash", e["id"], c.output_dir(e["id"], "hash"))
    job.steps.append(hash_evidence_step(c, e["id"]))
    return runner.submit(job)


@app.post("/api/evidence/<eid>/update")
def evidence_update(eid):
    c = case()
    b = request.json or {}
    ev = c.evidence(eid)
    if not ev:
        return err("No such evidence", 404)
    upd = {k: b[k] for k in ("name", "notes", "type") if k in b}
    if "type" in upd:
        from .core.detect import leapp_input_type
        d = dict(ev["details"])
        d["leapp_type"] = leapp_input_type(upd["type"], ev["kind"])
        d["label"] = TYPES.get(upd["type"], upd["type"])
        upd["details"] = d
        c.log("EVIDENCE TYPE CHANGED", f"{eid} {ev['type']} -> {upd['type']}")
    c.update_evidence(eid, **upd)
    return jsonify(evidence=c.evidence(eid))


@app.post("/api/evidence/<eid>/hash")
def evidence_hash(eid):
    c = case()
    return jsonify(job=_queue_hash(c, c.evidence(eid)))


# ---------------- analysis ----------------

@app.get("/api/modules")
def api_modules():
    ev = case().evidence(request.args["evidence"])
    return jsonify(modules=modules.applicable(ev))


@app.post("/api/run")
def api_run():
    c = case()
    b = request.json or {}
    ids = []
    errors = []
    for eid in b.get("evidence", []):
        ev = c.evidence(eid)
        for m in b.get("modules", []):
            try:
                if ev["type"] not in modules.BY_ID[m["id"]].applies:
                    continue
                job = modules.build_job(c, ev, m["id"], m.get("options") or {})
                ids.append(runner.submit(job))
            except Exception as e:
                errors.append(f"{m['id']} on {eid}: {e}")
    return jsonify(jobs=ids, errors=errors)


@app.get("/api/jobs")
def api_jobs():
    return jsonify(jobs=case().jobs(300) if STATE["case"] else [])


@app.get("/api/jobs/<int:jid>/log")
def job_log(jid):
    j = case().job(jid)
    if not j:
        return err("no such job", 404)
    off = int(request.args.get("offset", 0))
    p = Path(j["log"])
    if not p.exists():
        return jsonify(text="", offset=0, status=j["status"])
    with open(p, "rb") as f:
        size = p.stat().st_size
        if off == 0 and size > 400_000:
            off = size - 400_000
        f.seek(off)
        data = f.read(1_000_000)
    return jsonify(text=data.decode("utf-8", "replace"), offset=off + len(data), status=j["status"], job=j)


@app.post("/api/jobs/<int:jid>/cancel")
def job_cancel(jid):
    return jsonify(ok=runner.cancel(jid))


@app.get("/api/outputs")
def api_outputs():
    c = case()
    outs = modules.outputs_for(c)
    for o in outs:
        for k in ("entry",):
            if o.get(k) and c.contains(Path(o[k])):
                o["entry_url"] = "/case/" + Path(o[k]).resolve().relative_to(c.root.resolve()).as_posix()
        o["files"] = [{"path": f, "name": Path(f).name} for f in o["files"]]
    return jsonify(outputs=outs)


# ---------------- result viewers ----------------

def _flatten(v):
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, default=str)
    return v


@app.get("/api/table")
def api_table():
    c = case()
    p = Path(request.args["path"])
    if not c.contains(p) or not p.exists():
        return err("not found", 404)
    off, lim = int(request.args.get("offset", 0)), int(request.args.get("limit", 200))
    q = (request.args.get("q") or "").lower()
    rows, cols, matched = [], [], 0
    seen_cols = set()

    def consider(rec):
        nonlocal matched
        if q and q not in json.dumps(rec, ensure_ascii=False, default=str).lower():
            return
        matched += 1
        if off < matched <= off + lim:
            flat = {k: _flatten(v) for k, v in rec.items()}
            for k in flat:
                if k not in seen_cols:
                    seen_cols.add(k)
                    cols.append(k)
            rows.append(flat)

    if p.suffix.lower() == ".csv":
        with open(p, encoding="utf-8-sig", errors="replace", newline="") as f:
            for rec in csv.DictReader(f):
                consider(rec)
    else:
        with open(p, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f):
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    rec = {"line": line}
                if isinstance(rec, list):
                    for r in rec:
                        consider(r if isinstance(r, dict) else {"value": r})
                elif isinstance(rec, dict):
                    consider(rec)
                if i > 3_000_000:
                    break
    # hide dissect record plumbing columns at the end
    tail = [c for c in cols if c.startswith("_")]
    cols = [c for c in cols if not c.startswith("_")] + tail
    return jsonify(columns=cols, rows=rows, total=matched, offset=off)


@app.get("/api/summary")
def api_summary():
    c = case()
    p = Path(request.args["dir"]) / "summary.json"
    if not c.contains(p) or not p.exists():
        return jsonify({})
    return jsonify(json.loads(p.read_text("utf-8")))


@app.get("/api/transcripts")
def api_transcripts():
    c = case()
    res = []
    q = (request.args.get("q") or "").lower()
    for o in modules.outputs_for(c):
        if o["module"] != "whisper":
            continue
        p = Path(o["outdir"]) / "transcripts.jsonl"
        if not p.exists():
            continue
        for line in open(p, encoding="utf-8"):
            r = json.loads(line)
            if q and q not in r["text"].lower() and q not in r["file"].lower():
                continue
            r["evidence"] = o["evidence"]
            r["job"] = o["job"]
            r["srt_url"] = "/case/" + (Path(o["outdir"]) / r["srt"]).resolve().relative_to(c.root.resolve()).as_posix()
            r["srt_path"] = str(Path(o["outdir"]) / r["srt"])
            res.append(r)
    return jsonify(transcripts=res)


def _media_dirs(c: Case, evidence: str | None):
    dirs = []
    for o in modules.outputs_for(c):
        if o["module"] == "clip" and (not evidence or o["evidence"] == evidence):
            if (Path(o["outdir"]) / "items.jsonl").exists():
                dirs.append(o)
    return dirs


def _media_item(c: Case, it: dict, d: str, ev: str) -> dict:
    it["thumb_url"] = "/case/" + (Path(d) / it["thumb"]).resolve().relative_to(c.root.resolve()).as_posix()
    it["evidence"] = ev
    it["dir"] = d
    return it


@app.get("/api/media")
def api_media():
    """Browse indexed media: filter by tag / AI score, sorted."""
    c = case()
    ev = request.args.get("evidence") or None
    tag = request.args.get("tag") or ""
    sort = request.args.get("sort", "ai")
    min_ai = float(request.args.get("min_ai", 0))
    lim = int(request.args.get("limit", 300))
    res, tags = [], {}
    for o in _media_dirs(c, ev):
        for line in open(Path(o["outdir"]) / "items.jsonl", encoding="utf-8"):
            it = json.loads(line)
            top = (it.get("tags") or [[None, 0]])[0]
            if top[0]:
                tags[top[0]] = tags.get(top[0], 0) + 1
            if tag and top[0] != tag:
                continue
            if it.get("ai_score", 0) < min_ai:
                continue
            res.append(_media_item(c, it, o["outdir"], o["evidence"]))
    if sort == "ai":
        res.sort(key=lambda x: -x.get("ai_score", 0))
    elif sort == "tag":
        res.sort(key=lambda x: -((x.get("tags") or [[None, 0]])[0][1]))
    return jsonify(items=res[:lim], total=len(res), tags=sorted(tags.items(), key=lambda x: -x[1]))


class ClipServer:
    def __init__(self):
        self.proc = None
        self.lock = threading.Lock()

    def ensure(self):
        if self.proc and self.proc.poll() is None:
            return
        info = tools.resolve("ai")
        if not info["installed"]:
            raise RuntimeError("Install the AI models from the Tools page first.")
        from .core.config import MODULES_DIR
        self.proc = subprocess.Popen([info["python"], str(MODULES_DIR / "clip_query.py"), settings.get("ai_device")],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     text=True, encoding="utf-8", creationflags=NOWIN, bufsize=1)
        line = self.proc.stdout.readline()
        if not line or not json.loads(line).get("ready"):
            raise RuntimeError("The CLIP search process failed to start.")

    def ask(self, req: dict) -> dict:
        with self.lock:
            self.ensure()
            self.proc.stdin.write(json.dumps(req) + "\n")
            self.proc.stdin.flush()
            return json.loads(self.proc.stdout.readline())


clip = ClipServer()


@app.post("/api/media/search")
def media_search():
    c = case()
    b = request.json or {}
    dirs = _media_dirs(c, b.get("evidence"))
    if not dirs:
        return err("No AI image index yet. Run the 'AI image index' module on some evidence first.")
    evmap = {o["outdir"]: o["evidence"] for o in dirs}
    req = {"op": b.get("op", "text"), "text": b.get("text", ""), "dirs": list(evmap), "k": int(b.get("k", 200))}
    if req["op"] == "similar":
        req.update(dir=b["dir"], i=int(b["i"]))
    try:
        r = clip.ask(req)
    except RuntimeError as e:
        return err(e)
    if not r.get("ok"):
        return err(r.get("error"))
    items = [_media_item(c, it, it["dir"], evmap.get(it["dir"], "")) for it in r["results"]]
    return jsonify(items=items)


# ---------------- tools ----------------

@app.get("/api/tools")
def api_tools():
    return jsonify(tools=tools.status_all(), git=tools.have_git())


def _ai_job_busy() -> bool:
    return any(j["status"] in ("queued", "running") and ("AI" in j["title"]) for j in _scratch_case().jobs(30))


@app.post("/api/tools/<tid>/install")
def tool_install(tid):
    c = STATE["case"]
    if tid == "ai" and _ai_job_busy():
        return err("An AI install is already running — wait for it to finish (two at once damage PyTorch).")
    steps = tools.install_steps(tid)
    # Tool installs aren't case activity; they are tracked in a separate app-level job list.
    out = data_dir() / "install_logs" / tid
    job = Job(f"Install {tools.BY_ID[tid].name}", "install", None, out)
    job.steps = steps
    jid = runner.submit(job, case=_scratch_case())
    return jsonify(job=jid)


def _submit_install(title, steps, tid="ai"):
    out = data_dir() / "install_logs" / tid
    job = Job(title, "install", None, out)
    job.steps = steps
    return runner.submit(job, case=_scratch_case())


@app.get("/api/ai/status")
def ai_status():
    import importlib.util
    from .core.config import MODULES_DIR
    spec = importlib.util.spec_from_file_location("ai_models", MODULES_DIR / "ai_models.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    md = tools.ai_models_dir()
    c, w = m.clip_file(md), m.whisper_dir(md)
    return jsonify(root=str(tools.ai_root()), models=str(md), clip=str(c) if c else None, whisper=str(w) if w else None,
                   long_paths=tools._long_paths_ok(), vc_redist=tools._vc_redist_ok(), nvidia=tools._have_nvidia(),
                   env=tools.venv_python(tools._venv("ai")).exists(), clip_dir=str(md / m.CLIP_DIR),
                   whisper_dir=str(md / m.WHISPER_DIR), clip_repo=m.CLIP_REPO, whisper_repo=m.WHISPER_REPO,
                   clip_files=m.CLIP_FILES, whisper_files=m.WHISPER_FILES)


@app.post("/api/ai/repair")
def ai_repair():
    if _ai_job_busy():
        return err("An AI install is already running.")
    return jsonify(job=_submit_install("Repair AI models (clean reinstall)", tools.ai_install_steps(clean=True)))


@app.post("/api/ai/test")
def ai_test():
    try:
        return jsonify(job=_submit_install("Test AI setup (CLIP + Whisper)", tools.ai_test_steps()))
    except ValueError as e:
        return err(e)


@app.post("/api/ai/pack/create")
def ai_pack_create():
    b = request.json or {}
    dest = (b.get("dest") or "").strip().strip('"')
    if not dest or not Path(dest).is_dir():
        return err("Choose an existing folder (a USB drive works) for the pack.")
    return jsonify(job=_submit_install("Create offline AI pack", tools.ai_pack_create_steps(dest, bool(b.get("gpu"))),
                                       "ai_pack"))


@app.post("/api/ai/pack/install")
def ai_pack_install():
    b = request.json or {}
    if _ai_job_busy():
        return err("An AI install is already running.")
    try:
        return jsonify(job=_submit_install("Install AI from offline pack",
                                           tools.ai_pack_install_steps((b.get("path") or "").strip().strip('"'))))
    except ValueError as e:
        return err(e)


@app.post("/api/ai/models/open")
def ai_models_open():
    md = tools.ai_models_dir()
    (md / "clip-vit-l-14").mkdir(parents=True, exist_ok=True)
    (md / "faster-whisper-large-v3-turbo").mkdir(parents=True, exist_ok=True)
    if IS_WINDOWS:
        subprocess.Popen(["explorer", str(md)])
    return jsonify(path=str(md))


_SCRATCH = {}


def _scratch_case() -> Case:
    if "c" not in _SCRATCH:
        root = data_dir() / "app_jobs"
        root.mkdir(exist_ok=True)
        c = Case(root)
        c.set_info(name="Tool installs", number="-", examiner=settings.get("examiner") or "")
        c.mark_interrupted_jobs()   # clear installs left "running"/"queued" by an unclean shutdown
        _SCRATCH["c"] = c
    return _SCRATCH["c"]


@app.get("/api/install_jobs")
def install_jobs():
    c = _scratch_case()
    return jsonify(jobs=c.jobs(50))


@app.get("/api/install_jobs/<int:jid>/log")
def install_job_log(jid):
    c = _scratch_case()
    j = c.job(jid)
    if not j:
        return err("no such job", 404)
    p = Path(j["log"])
    return jsonify(text=p.read_text("utf-8", "replace")[-300000:] if p.exists() else "", status=j["status"])


@app.post("/api/tools/<tid>/locate")
def tool_locate(tid):
    p = (request.json or {}).get("path", "").strip().strip('"')
    if p and not Path(p).exists():
        return err("That path doesn't exist.")
    settings.set_tool_path(tid, p or None)
    return jsonify(tool=tools.resolve(tid))


@app.post("/api/tools/<tid>/launch")
def tool_launch(tid):
    b = request.json or {}
    args = []
    ev = None
    if b.get("evidence"):
        ev = case().evidence(b["evidence"])
    if tid == "crush" and ev:
        args = [ev["path"]]
    elif tid in ("ileapp", "aleapp"):
        info = tools.resolve(tid)
        gui = Path(info["path"]).with_name(f"{tid}GUI.py")
        if gui.exists():
            subprocess.Popen([info["python"], str(gui)], cwd=str(gui.parent), creationflags=NOWIN)
            return jsonify(ok=True)
    elif tid == "spectacular":
        args = ["--gui"]
    elif tid == "gleapp":
        gcase = b.get("gleapp_case")
        if not gcase:
            return err("Open GLEAPP from a finished GLEAPP run (Results page).")
        args = ["-c", gcase, "desktop"]
    elif tid == "velociraptor":
        args = ["gui"]
    tools.launch(tid, args)
    if STATE["case"]:
        STATE["case"].log("TOOL LAUNCHED", f"{tid} {' '.join(args)}")
    return jsonify(ok=True)


@app.post("/api/tools/igor/run")
def igor_run():
    """Run the bundled Igor parser on an extraction. Results import into the case
    automatically (like iLEAPP/ALEAPP) and appear in the artifact menu + dashboard."""
    import datetime as _dt
    c = case()
    b = request.json or {}
    src = (b.get("input") or b.get("path") or "").strip().strip('"')
    if not src:
        return err("Choose an extraction (folder, .zip/.tar, or backup) to parse.")
    if not Path(src).exists():
        return err(f"Not found on this machine:\n{src}")
    plat = b.get("platform") if b.get("platform") in ("ios", "android") else None
    aux = (b.get("keychain") or b.get("keystore") or "").strip().strip('"') or None
    stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    outdir = c.root / "igor" / f"igor_{stamp}"
    name = b.get("name") or Path(src).name
    argv = [sys.executable, str(MODULES_DIR / "igor_run.py"), "--input", src, "--out", str(outdir)]
    if plat:
        argv += ["--platform", plat]
    if aux:
        argv += ["--keychain", aux]
    job = Job(f"Igor — {name}", "igor", b.get("evidence"), outdir,
              options={"input": src, "platform": plat or "auto", "keychain": bool(aux)})
    job.steps.append(Step(argv, "Igor parse", cwd=str(MODULES_DIR)))
    jid = runner.submit(job, c)
    c.log("IGOR RUN", f"{name} ({plat or 'auto'})")
    return jsonify(job=jid)


# ---------------- acquisition ----------------

@app.get("/api/acquire/ios/devices")
def ios_devices():
    return jsonify(acquire.ios_devices())


@app.post("/api/acquire/ios/backup")
def ios_backup():
    b = request.json or {}
    return jsonify(job=runner.submit(acquire.ios_backup_job(case(), b.get("udid", ""), b.get("name", ""))))


@app.get("/api/acquire/android/devices")
def android_devices():
    return jsonify(acquire.android_devices())


@app.post("/api/acquire/android/pull")
def android_pull():
    b = request.json or {}
    paths = [p.strip() for p in (b.get("paths") or "/sdcard/").splitlines() if p.strip()]
    return jsonify(job=runner.submit(acquire.android_pull_job(case(), b["serial"], b.get("name", ""), paths,
                                                               bool(b.get("bugreport")))))


@app.get("/api/acquire/ftk/drives")
def ftk_drives():
    return jsonify(acquire.ftk_drives())


@app.get("/api/acquire/ftk/help")
def ftk_help():
    return jsonify(text=acquire.ftk_help())


@app.post("/api/acquire/ftk/image")
def ftk_image():
    return jsonify(job=runner.submit(acquire.ftk_image_job(case(), request.json or {})))


# ---------------- files / OS ----------------

@app.get("/api/browse")
def browse():
    p = request.args.get("path") or ""
    if not p:
        if IS_WINDOWS:
            import string
            drives = [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
            return jsonify(path="", parent=None, entries=[{"name": d, "path": d, "dir": True} for d in drives])
        p = "/"
    pp = Path(p)
    if not pp.is_dir():
        return err("Not a folder")
    ents = []
    try:
        for c in sorted(pp.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
            try:
                ents.append({"name": c.name, "path": str(c), "dir": c.is_dir(),
                             "size": c.stat().st_size if c.is_file() else None})
            except OSError:
                pass
    except PermissionError:
        return err("Access denied")
    parent = str(pp.parent) if pp.parent != pp else ""
    return jsonify(path=str(pp), parent=parent, entries=ents[:5000])


@app.post("/api/open")
def os_open():
    p = (request.json or {}).get("path", "")
    if not Path(p).exists():
        return err("Path not found")
    if IS_WINDOWS:
        os.startfile(p)  # noqa
    elif sys.platform == "darwin":
        subprocess.Popen(["open", p])
    else:
        subprocess.Popen(["xdg-open", p])
    return jsonify(ok=True)


@app.post("/api/reveal")
def os_reveal():
    p = (request.json or {}).get("path", "")
    if IS_WINDOWS and Path(p).exists():
        subprocess.Popen(["explorer", "/select,", p])
        return jsonify(ok=True)
    return os_open()


from . import review_api  # noqa: E402,F401  (registers the review workspace routes)
from . import media_api  # noqa: E402,F401  (Data Options, File Types, Media Analysis, registry, hex, HxD)
from . import vmboot_api  # noqa: E402,F401  (Boot as VM — VMware)
