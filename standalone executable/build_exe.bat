@echo off
REM ===== Build the standalone Frankenstein AIO executable (run on Windows) =====
REM Requires Python 3.11+ on PATH. Produces: dist\Frankenstein AIO\Frankenstein AIO.exe
setlocal
cd /d "%~dp0"
echo Creating a clean build environment...
python -m venv .buildenv || goto :err
call .buildenv\Scripts\activate.bat
echo Installing the app requirements + PyInstaller...
pip install --upgrade pip
pip install -r "..\requirements.txt" || goto :err
pip install pyinstaller || goto :err
echo Building (one-folder app)...
pyinstaller --noconfirm frankenstein.spec || goto :err
echo.
echo DONE. Share the whole folder:  "%~dp0dist\Frankenstein AIO"
echo Run it with:                    "dist\Frankenstein AIO\Frankenstein AIO.exe"
pause
exit /b 0
:err
echo.
echo BUILD FAILED. See the messages above.
pause
exit /b 1
