@echo off
REM Headless check that the standalone EXE boots and its decryption stack loads,
REM WITHOUT opening the GUI. Points the keychain runner at an empty folder:
REM it imports the bundled DYFYK + cryptography, finds 0 keychains, exits 0.
cd /d "%~dp0"
set "EXE=%~dp0dist\Frankenstein AIO\Frankenstein AIO.exe"
set "KR=%~dp0dist\Frankenstein AIO\_internal\dfir_aio\modules\keychain_run.py"
if not exist "%TEMP%\fk_smoke_in" mkdir "%TEMP%\fk_smoke_in"
if not exist "%~dp0smoke_out" mkdir "%~dp0smoke_out"
echo ===== Frankenstein AIO standalone smoke test ===== > smoke_log.txt
echo %date% %time% >> smoke_log.txt
"%EXE%" "%KR%" --evidence "%TEMP%\fk_smoke_in" --etype ios_ffs -o "%~dp0smoke_out" >> smoke_log.txt 2>&1
echo EXITCODE=%errorlevel% >> smoke_log.txt
echo. >> smoke_log.txt
echo If EXITCODE=0 and you see "Keychain module done." above, the frozen EXE boots
echo and the DYFYK/cryptography stack loads correctly. >> smoke_log.txt
type smoke_log.txt
echo.
echo (full log saved to smoke_log.txt)
pause
