#!/usr/bin/env python3
"""PyInstaller entry point for the standalone Frankenstein AIO executable.

The app launches its parsers/tools as separate processes with
[sys.executable, <some_run.py>, ...]. In a frozen build sys.executable is this
.exe, so we dispatch: if the first argument is a bundled .py runner, run it;
otherwise start the GUI. This lets the single executable serve both roles.
"""
import os, sys, runpy

HERE = os.path.dirname(os.path.abspath(__file__))
for p in (HERE, os.path.join(HERE, "..")):
    if p not in sys.path:
        sys.path.insert(0, p)

if len(sys.argv) > 1 and sys.argv[1].lower().endswith(".py") and os.path.isfile(sys.argv[1]):
    script = sys.argv.pop(1)
    # Runner scripts import their siblings as top-level modules
    # (e.g. `from common import entries`), so put their own directory on sys.path.
    script_dir = os.path.dirname(os.path.abspath(script))
    if script_dir not in sys.path:
        sys.path.insert(0, script_dir)
    sys.argv[0] = script
    runpy.run_path(script, run_name="__main__")
else:
    from dfir_aio.app import main
    main()
