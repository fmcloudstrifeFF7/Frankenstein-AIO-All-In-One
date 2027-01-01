import argparse
import json
from pathlib import Path
from . import engine, report, __version__


def _add_scan_args(ap):
    ap.add_argument("input", help="extraction root (iOS full-file-system / backup, or Android /data extraction); folder, .zip or .tar")
    ap.add_argument("-p", "--platform", choices=["ios", "android"], help="force platform (default: auto-detect)")
    ap.add_argument("--max-rows", type=int, default=1000, help="max sample rows per SQLite table (default 1000)")
    ap.add_argument("--max-media", type=int, default=50, help="max media/other files listed per artifact (default 50)")


def main():
    ap = argparse.ArgumentParser(prog="igor",
        description="Igor — mobile-forensics workbench & artifact finder for iOS/Android (SANS DFIR posters).")
    ap.add_argument("-V", "--version", action="version", version=f"Igor {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    sp = sub.add_parser("scan", help="scan an extraction and build the static HTML report")
    _add_scan_args(sp)
    sp.add_argument("-o", "--out", default="igor_report", help="output folder (default: igor_report)")
    sp.add_argument("--copy", action="store_true", help="also export copies of every found artifact")
    sp.add_argument("--keychain", "--keystore", dest="aux", help="iOS keychain / Android keystore file to ingest with an FFS")

    wp = sub.add_parser("web", help="open the interactive examiner workbench (optionally scan an extraction)")
    wp.add_argument("input", nargs="?", help="extraction to load now; omit to add a source from inside the workbench")
    wp.add_argument("-p", "--platform", choices=["ios", "android"], help="force platform (default: auto-detect)")
    wp.add_argument("--max-rows", type=int, default=1000, help="max sample rows per SQLite table (default 1000)")
    wp.add_argument("--max-media", type=int, default=50, help="max media/other files listed per artifact (default 50)")
    wp.add_argument("--port", type=int, default=8731, help="port (default 8731; next free port is used if taken)")
    wp.add_argument("--no-browser", action="store_true", help="do not auto-open a browser")
    wp.add_argument("--keychain", "--keystore", dest="aux", help="iOS keychain / Android keystore file to ingest with an FFS")

    # Back-compat: bare `igor <extraction>` behaves like `igor scan`.
    import sys
    argv = sys.argv[1:]
    if argv and argv[0] not in ("scan", "web", "-h", "--help", "-V", "--version"):
        argv = ["scan"] + argv
    a = ap.parse_args(argv)
    if not a.cmd:
        ap.print_help()
        return

    if a.cmd == "web":
        from . import web
        if a.input:
            print(f"Igor {__version__} — scanning {a.input} for the workbench …")
            res = engine.scan(a.input, a.platform, None, a.max_rows, a.max_media, False, aux=getattr(a, "aux", None))
            web.serve(res, res.get("root") or a.input, res.get("platform") or a.platform,
                      port=a.port, open_browser=not a.no_browser)
        else:
            print(f"Igor {__version__} — starting workbench (add a source in the Source tab) …")
            web.serve(port=a.port, open_browser=not a.no_browser)
        return

    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    print(f"Igor {__version__} — scanning {a.input}")
    res = engine.scan(a.input, a.platform, out, a.max_rows, a.max_media, a.copy, aux=getattr(a, "aux", None))
    report.build(res, out / "report.html")
    try:
        from . import lava_export
        lv = lava_export.write_lava(res, out)
        print(f"[igor] lava    : {lv['lava']}  ({lv['tables']} tables — import this folder in Frankenstein AIO)")
    except Exception as e:  # noqa: BLE001
        print(f"[igor] lava export skipped: {e}")
    hit = sum(1 for x in res["apps"] if x["artifact_count"])
    print(f"\n[igor] done — {hit} apps with artifacts, "
          f"{sum(x['artifact_count'] for x in res['apps'])} artifacts total.")
    print(f"[igor] report : {out / 'report.html'}")
    print(f"[igor] json   : {out / 'findings.json'}")


if __name__ == "__main__":
    main()
