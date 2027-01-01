STANDALONE FRANKENSTEIN AIO EXECUTABLE  (BUILT)
===============================================

ALREADY BUILT:  dist\Frankenstein AIO\Frankenstein AIO.exe
Share it by copying the whole "dist\Frankenstein AIO" folder to another Win10/11
PC, or hand over:  "Frankenstein AIO v2.6 - portable (share this).zip"

QUICK CHECK:   double-click _smoke_test.bat  (headless; pass = EXITCODE=0)
RUN THE APP:   double-click "dist\Frankenstein AIO\Frankenstein AIO.exe"

TARGET PC NEEDS: Windows 10/11 (uses the built-in Edge WebView2 runtime). No Python
needed. External tools (LEAPP, DFX, Volatility, etc.) and optional AI models are
located on that PC / installed from the Tools page — they are not bundled.

TO REBUILD FROM SOURCE:
  * _build_now.bat   — builds using the installed app's venv (what produced this build)
  * build_exe.bat    — builds in a fresh venv from requirements.txt (portable/generic)
  Both run: pyinstaller frankenstein.spec  (entry: run_frankenstein.py)

NOTE: the build\ folder here is PyInstaller scratch and can be deleted.
