@echo off
REM Build using the installed app's venv (already has every dependency).
cd /d "%~dp0"
set "APPPY=C:\Users\Bcert 24 02\AppData\Local\Programs\DFIR-AIO\venv\Scripts\python.exe"
echo ===== Frankenstein AIO standalone build ===== > build_log.txt
echo Started %date% %time% >> build_log.txt
echo Using %APPPY% >> build_log.txt
"%APPPY%" -m pip install --upgrade pyinstaller >> build_log.txt 2>&1
"%APPPY%" -m pip install --upgrade pyhindsight >> build_log.txt 2>&1
echo --- running PyInstaller --- >> build_log.txt
"%APPPY%" -m PyInstaller --noconfirm --clean frankenstein.spec >> build_log.txt 2>&1
echo EXITCODE=%errorlevel% >> build_log.txt
echo Finished %date% %time% >> build_log.txt
echo DONE > _build_done.flag
echo. >> build_log.txt
echo Build finished. See build_log.txt. Window can be closed.
pause
