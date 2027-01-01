import os
import sys
import traceback
from pathlib import Path


def _crash(exc: BaseException) -> None:
    """Write any startup/import failure to a log the user can find, since pythonw has no console."""
    try:
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        p = Path(base) / "DFIR-AIO"
        p.mkdir(parents=True, exist_ok=True)
        with open(p / "startup_error.log", "w", encoding="utf-8") as f:
            f.write("DFIR-AIO failed to start:\n\n")
            f.write("".join(traceback.format_exception(type(exc), exc, exc.__traceback__)))
    except Exception:
        pass


try:
    from dfir_aio.app import main
    main()
except SystemExit:
    raise
except BaseException as e:  # noqa: BLE001
    _crash(e)
    raise
