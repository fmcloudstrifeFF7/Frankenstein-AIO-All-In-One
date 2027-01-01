"""Open GLEAPP's own desktop GUI, set up for one DFIR-AIO data source.

Runs inside GLEAPP's environment (its Python, its source folder on sys.path). It starts GLEAPP's web app
exactly as `gleapp desktop` does and opens GLEAPP's window, then fills in GLEAPP's own New case form:
the case folder (DFIR-AIO's output folder for this evidence, beside iLEAPP / ALEAPP / SpecTacular), the case
name, the examiner, the evidence as the source, and every ingest option ticked. Nothing is started: the
examiner reviews the form and presses GLEAPP's "Create case & ingest" button. With an existing GLEAPP case
(--case pointing at a folder holding case.gleapp) the window simply opens that case.

    python gleapp_launch.py --gleapp-src DIR --case DIR [--source PATH --ev E001 --name NAME --examiner NAME]
    python gleapp_launch.py --exe GLEAPP.exe --case DIR [...]

With --exe (GLEAPP's packaged Windows build, which cannot be imported) GLEAPP.exe is started in its own
`web` mode on a private port and DFIR-AIO shows that interface in a window, with the same prefill; closing
the window stops GLEAPP.exe.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import socket
import sys
import threading
import time
import webbrowser

PREFILL = r"""
(function () {
  var cfg = %s, tries = 0;
  var t = setInterval(function () {
    if (++tries > 480) { clearInterval(t); return; }
    var l = document.getElementById('launcher');
    if (typeof addSource !== 'function' || !document.getElementById('newPath') || !l || l.style.display === 'none') return;
    clearInterval(t);
    function fire(e, ev) { e.dispatchEvent(new Event(ev, { bubbles: true })); }
    function set(id, v) { var e = document.getElementById(id); if (e && v != null) { e.value = v; fire(e, 'input'); fire(e, 'change'); } }
    set('newName', cfg.name); set('newPath', cfg.case); set('newExaminer', cfg.examiner);
    ['optScreen', 'optStash', 'optExpand', 'optDocs', 'optCarve', 'optStage', 'optSavedCats', 'optSavedFlags'].forEach(function (id) {
      var e = document.getElementById(id);
      if (!e) return;
      var row = document.getElementById(id + 'Row');
      if (row && row.style.display === 'none') return;          // nothing saved to add
      if (!e.checked) { e.checked = true; fire(e, 'change'); }
    });
    var k = document.getElementById('optKf');
    if (k) { k.value = k.max || 16; fire(k, 'input'); }
    Promise.resolve(addSource(cfg.source)).then(function () {
      try { toast('DFIR-AIO filled in ' + cfg.ev + ' and every ingest option. Review, then press Create case & ingest.'); } catch (e) {}
    });
    var o = document.getElementById('optScreen'); var d = o && o.closest('details'); if (d) d.open = true;
    var g = document.getElementById('createGo');
    if (g) { g.scrollIntoView({ block: 'center' }); g.style.boxShadow = '0 0 0 3px #39FF88'; }
  }, 250);
})();
"""


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def start_exe(exe: str, case: str, log):
    """Start GLEAPP.exe's own web server for `case` on a free port; returns (process, url)."""
    import subprocess
    port = free_port()
    argv = [exe, "-c", case, "web", "--host", "127.0.0.1", "--port", str(port), "--no-browser"]
    kw = {"creationflags": 0x08000000} if os.name == "nt" else {}      # CREATE_NO_WINDOW
    proc = subprocess.Popen(argv, cwd=os.path.dirname(exe), stdin=subprocess.DEVNULL, stdout=log, stderr=log, **kw)
    t0 = time.time()
    while time.time() - t0 < 180:                       # first start of a frozen build can be slow
        if proc.poll() is not None:
            raise RuntimeError(f"GLEAPP.exe exited with code {proc.returncode} before its interface came up")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return proc, f"http://127.0.0.1:{port}/"
        except OSError:
            time.sleep(0.4)
    proc.kill()
    raise RuntimeError("GLEAPP.exe did not start its interface within 3 minutes")


def stop_proc(proc):
    if proc is None or proc.poll() is not None:
        return
    if os.name == "nt":
        import subprocess
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True,
                       creationflags=0x08000000)
    else:
        proc.terminate()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gleapp-src", default="")
    ap.add_argument("--exe", default="")
    ap.add_argument("--case", required=True)
    ap.add_argument("--source", default="")
    ap.add_argument("--ev", default="")
    ap.add_argument("--name", default="")
    ap.add_argument("--examiner", default="")
    a = ap.parse_args()
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    existing = os.path.exists(os.path.join(a.case, "case.gleapp"))
    proc, app, srv, ver = None, None, None, ""
    if a.gleapp_src:
        try:
            sys.path.insert(0, a.gleapp_src)
            import gleapp.web.app  # noqa: F401
        except Exception as e:  # noqa: BLE001
            if not a.exe:
                raise
            print(f"[warn] GLEAPP source at {a.gleapp_src} can't be loaded ({e}); using {a.exe} instead", flush=True)
            a.gleapp_src = ""
    if not a.gleapp_src and a.exe:
        os.makedirs(os.path.dirname(a.case) or ".", exist_ok=True)
        print(f"Starting {a.exe} (packaged GLEAPP) in web mode...", flush=True)
        proc, url = start_exe(a.exe, a.case, sys.stdout)
    else:
        if not a.gleapp_src:
            print("[error] neither --gleapp-src nor --exe given", flush=True)
            return 2
        sys.path.insert(0, a.gleapp_src)
        os.chdir(a.gleapp_src)
        from werkzeug.serving import make_server
        from gleapp.web.app import create_app
        try:
            from gleapp import __version__ as ver
        except Exception:  # noqa: BLE001
            ver = ""
        app = create_app(a.case if existing else None, native=True)
        port = free_port()
        srv = make_server("127.0.0.1", port, app, threaded=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        for _ in range(100):
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    break
            except OSError:
                time.sleep(0.1)
        url = f"http://127.0.0.1:{port}/"
    js = None if existing or not a.source else PREFILL % json.dumps(
        {"case": a.case, "source": a.source, "ev": a.ev, "name": a.name, "examiner": a.examiner})
    print(f"GLEAPP {ver} at {url} - case folder {a.case}" + (" (existing case)" if existing else f", source {a.source}"), flush=True)

    def close():
        if app is not None:
            try:
                st = app.config.get("STATE", {})
                if st.get("close_current"):
                    st["close_current"]()
                if st.get("shutdown"):
                    st["shutdown"]()
            except Exception:  # noqa: BLE001
                pass
        if srv is not None:
            srv.shutdown()
        stop_proc(proc)

    try:
        import webview
        if app is not None:
            try:
                from gleapp import _webview2_privacy
                _webview2_privacy.install()
            except Exception:  # noqa: BLE001
                pass
        win = webview.create_window(f"GLEAPP {ver} — {a.ev} {a.name}".replace("  ", " ").strip(), url, width=1440,
                                    height=900, min_size=(900, 600), text_select=True, confirm_close=False)
        if js:
            win.events.loaded += lambda: win.evaluate_js(js)
        webview.start()
        close()
        print("GLEAPP window closed.", flush=True)
        return 0
    except Exception as e:  # noqa: BLE001
        print(f"GLEAPP's window could not open ({e}); opening it in the browser. Fill in: case folder {a.case}, "
              f"source {a.source}, then tick every ingest option.", flush=True)
        webbrowser.open(url)
        try:
            while proc is None or proc.poll() is None:
                time.sleep(5)
        except KeyboardInterrupt:
            pass
        close()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
