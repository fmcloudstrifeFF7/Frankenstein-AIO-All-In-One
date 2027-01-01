"""Entry point: start the local server and open the desktop window."""
from __future__ import annotations

import argparse
import os
import sys
import threading
import webbrowser

from werkzeug.serving import make_server

from .core.config import APP_NAME, ASSETS_DIR, IS_WINDOWS
from .server import app


class Api:
    """Native file dialogs exposed to the page (pywebview js_api)."""

    def __init__(self):
        self._window = None          # underscore: pywebview must not walk the native window object (it hangs the UI)

    def pick(self, mode="file", start=""):
        import webview
        fd = getattr(webview, "FileDialog", None)          # pywebview >= 5
        if fd is not None:
            kind = fd.FOLDER if mode == "folder" else fd.OPEN
        else:
            kind = webview.FOLDER_DIALOG if mode == "folder" else webview.OPEN_DIALOG
        start = start if start and os.path.isdir(start) else (os.path.dirname(start) if start else "")
        r = self._window.create_file_dialog(kind, directory=start or "", allow_multiple=False)
        if not r:
            return ""
        return r[0] if isinstance(r, (list, tuple)) else r


def main():
    ap = argparse.ArgumentParser(prog="dfir-aio")
    ap.add_argument("--browser", action="store_true", help="open in the default web browser instead of a window")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--no-open", action="store_true", help="just run the server (testing)")
    args = ap.parse_args()
    if sys.stdout is None or sys.stderr is None:     # started with pythonw.exe (no console)
        from .core.config import data_dir
        log = open(data_dir() / "app.log", "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stderr = log

    srv = make_server("127.0.0.1", args.port, app, threaded=True)
    url = f"http://127.0.0.1:{srv.server_port}/"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"{APP_NAME} running at {url}", flush=True)

    if args.no_open:
        threading.Event().wait()
        return
    if not args.browser:
        try:
            import webview
            api = Api()
            win = webview.create_window(APP_NAME, url, js_api=api, width=1440, height=900, min_size=(1100, 700),
                                        background_color="#0B1016", text_select=True)
            api._window = win
            if IS_WINDOWS:   # own taskbar identity/icon instead of python's
                try:
                    import ctypes
                    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("DFIR-AIO.App")
                except Exception:
                    pass
            webview.start(private_mode=False)
            srv.shutdown()
            return
        except Exception as e:   # no WebView2 runtime etc.
            print(f"Desktop window unavailable ({e}); opening in your browser instead.", flush=True)
    webbrowser.open(url)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
