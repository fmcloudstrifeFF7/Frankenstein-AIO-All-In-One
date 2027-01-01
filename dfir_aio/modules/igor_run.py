"""Run Igor (vendored) as a Frankenstein module job.

Scans an iOS/Android extraction and writes the LEAPP 'LAVA' contract
(_lava_data.lava + _lava_artifacts.db) plus report.html / findings.json into
--out, so Frankenstein's existing import_leapp ingests the results (they then
appear in the left-side category menu and on the dashboard).

Usage: python igor_run.py --input <extraction> --out <dir> [--platform ios|android] [--keychain FILE]
"""
from __future__ import annotations
import argparse
import sys
from pathlib import Path

# make the vendored 'igor' package importable (…/dfir_aio/vendor)
VENDOR = Path(__file__).resolve().parent.parent / "vendor"
if str(VENDOR) not in sys.path:
    sys.path.insert(0, str(VENDOR))


def main():
    ap = argparse.ArgumentParser(prog="igor_run")
    ap.add_argument("--input", required=True, help="extraction: folder, .zip/.tar, or iOS backup")
    ap.add_argument("--out", required=True, help="output folder (LAVA + report land here)")
    ap.add_argument("--platform", choices=["ios", "android"], default=None)
    ap.add_argument("--keychain", "--keystore", dest="aux", default=None,
                    help="iOS keychain / Android keystore to ingest with an FFS")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)

    from igor import engine, lava_export, __version__
    try:
        from igor import report as _report
    except Exception:  # noqa: BLE001
        _report = None

    print(f"[igor {__version__}] scanning {a.input}", flush=True)
    res = engine.scan(a.input, a.platform, out, 1000, 50, False,
                      progress=lambda m: print(m, flush=True), aux=a.aux)
    lv = lava_export.write_lava(res, out)
    if _report:
        try:
            _report.build(res, out / "report.html")
        except Exception as e:  # noqa: BLE001
            print(f"[igor] report skipped: {e}", flush=True)
    apps = sum(1 for x in res.get("apps", []) if x.get("artifact_count"))
    chat_apps = len(res.get("messaging", []))
    print(f"[igor] done — {apps} apps, {chat_apps} messaging apps, {lv['tables']} artifact tables "
          f"-> {lv['lava']}", flush=True)
    print(f"[igor] Frankenstein will import these into the case artifact database.", flush=True)


if __name__ == "__main__":
    main()
