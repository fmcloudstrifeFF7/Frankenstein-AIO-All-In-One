# Open Source DFIR All in One - environment setup (run by Setup.exe; safe to re-run)
# Installs for the current user only. Needs an internet connection.
param(
    [Parameter(Mandatory = $true)][string]$AppDir
)
# 'Continue' so warnings that tools print on stderr don't abort setup; real failures are checked explicitly.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Host.UI.RawUI.WindowTitle = 'DFIR All in One - Setup'
$PyVersion = '3.12'
$PyInstallerUrl = 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-amd64.exe'
$Log = Join-Path $AppDir 'setup.log'
Start-Transcript -Path $Log -Append | Out-Null

function Step($msg) { Write-Host ''; Write-Host "==> $msg" -ForegroundColor Green }
function Info($msg) { Write-Host "    $msg" -ForegroundColor Gray }
function Warn($msg) { Write-Host "    ! $msg" -ForegroundColor Yellow }
function Have($cmd) { return [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }

try {
Write-Host ''
Write-Host '  OPEN SOURCE DFIR ALL IN ONE' -ForegroundColor Green
Write-Host '  Setting up. This takes a few minutes; keep this window open.' -ForegroundColor Gray

# ---------------------------------------------------------------- Python
function Find-Python {
    $cands = @()
    if (Have 'py') {
        try { $p = & py "-$PyVersion" -c 'import sys;print(sys.executable)' 2>$null; if ($LASTEXITCODE -eq 0 -and $p) { $cands += $p.Trim() } } catch {}
    }
    $cands += Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe"
    $cands += Join-Path $env:ProgramFiles 'Python312\python.exe'
    foreach ($c in $cands) { if ($c -and (Test-Path $c)) { return $c } }
    return $null
}

Step "Checking for Python $PyVersion"
$Python = Find-Python
if (-not $Python) {
    $installed = $false
    if (Have 'winget') {
        Info 'Installing Python 3.12 with winget (per-user)...'
        try {
            & winget install -e --id Python.Python.3.12 --scope user --silent --accept-source-agreements --accept-package-agreements | Out-Host
            $installed = $true
        } catch { Warn "winget failed: $_" }
    }
    $Python = Find-Python
    if (-not $Python) {
        Info 'Downloading the Python installer from python.org...'
        $tmp = Join-Path $env:TEMP 'python-3.12-setup.exe'
        Invoke-WebRequest -Uri $PyInstallerUrl -OutFile $tmp -UseBasicParsing -ErrorAction Stop
        Info 'Installing Python (per-user, no admin rights needed)...'
        $p = Start-Process -FilePath $tmp -ArgumentList '/quiet', 'InstallAllUsers=0', 'PrependPath=0', 'Include_launcher=1', 'Include_test=0', 'Include_tcltk=1' -Wait -PassThru
        Remove-Item $tmp -ErrorAction SilentlyContinue
        $Python = Find-Python
    }
}
if (-not $Python) { throw 'Python 3.12 could not be installed. Install it from python.org, then run Setup again.' }
Info "Using $Python"

# ---------------------------------------------------------------- Git (needed by some tools' dependencies)
Step 'Checking for Git'
if (Have 'git') {
    Info (& git --version)
} elseif (Have 'winget') {
    Info 'Installing Git for Windows with winget...'
    try {
        & winget install -e --id Git.Git --scope user --silent --accept-source-agreements --accept-package-agreements | Out-Host
        $env:Path = [Environment]::GetEnvironmentVariable('Path', 'User') + ';' + [Environment]::GetEnvironmentVariable('Path', 'Machine')
    } catch { Warn "Git install failed: $_" }
    if (-not (Have 'git')) { Warn 'Git is not available yet. ALEAPP needs it; install Git for Windows later from git-scm.com.' }
} else {
    Warn 'Git not found and winget is unavailable. Install Git for Windows from https://git-scm.com/download/win (ALEAPP needs it).'
}

# ---------------------------------------------------------------- App environment
Step 'Creating the app environment'
$Venv = Join-Path $AppDir 'venv'
if (-not (Test-Path (Join-Path $Venv 'Scripts\python.exe'))) {
    & $Python -m venv $Venv
    if ($LASTEXITCODE -ne 0) { throw 'Could not create the virtual environment.' }
}
$VPy = Join-Path $Venv 'Scripts\python.exe'
$VPyw = Join-Path $Venv 'Scripts\pythonw.exe'
& $VPy -m pip install --upgrade pip wheel setuptools --disable-pip-version-check | Out-Host
Step 'Installing app components (Flask, pywebview, YARA, 7-Zip support)'
& $VPy -m pip install --disable-pip-version-check -r (Join-Path $AppDir 'requirements.txt') | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'pip could not install the app requirements (check your internet connection).' }

# Microsoft Edge WebView2 runtime (the app window); present on almost all Windows 10/11 PCs
$wv = Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}' -ErrorAction SilentlyContinue
if (-not $wv) { $wv = Get-ItemProperty 'HKCU:\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}' -ErrorAction SilentlyContinue }
if (-not $wv) { Warn 'WebView2 runtime not detected; the app will open in your web browser instead. (Install "Microsoft Edge WebView2 Runtime" for the desktop window.)' }

# ---------------------------------------------------------------- Shortcuts
Step 'Creating shortcuts'
$Icon = Join-Path $AppDir 'dfir_aio\assets\app.ico'
$Programs = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
$Wsh = New-Object -ComObject WScript.Shell
function New-Shortcut($path, $admin, $extraArgs = '') {
    $s = $Wsh.CreateShortcut($path)
    $s.TargetPath = $VPyw
    $s.Arguments = ('-m dfir_aio ' + $extraArgs).Trim()
    $s.WorkingDirectory = $AppDir
    $s.IconLocation = "$Icon,0"
    $s.Description = 'Open Source DFIR All in One'
    $s.Save()
    if ($admin) {
        # set the "Run as administrator" flag inside the .lnk (needed for FTK Imager physical-drive imaging)
        $bytes = [IO.File]::ReadAllBytes($path)
        $bytes[0x15] = $bytes[0x15] -bor 0x20
        [IO.File]::WriteAllBytes($path, $bytes)
    }
}
# When WebView2 is missing the embedded window can't render, so the main shortcut opens in the browser instead.
$MainArgs = if ($wv) { '' } else { '--browser' }
New-Shortcut (Join-Path $Programs 'Open Source DFIR All in One.lnk') $false $MainArgs
New-Shortcut (Join-Path $Programs 'Open Source DFIR All in One (Administrator).lnk') $true $MainArgs
# Always provide an explicit browser-mode shortcut as a reliable fallback if the desktop window ever misbehaves.
New-Shortcut (Join-Path $Programs 'Open Source DFIR All in One (browser mode).lnk') $false '--browser'
if ($env:DFIR_AIO_DESKTOP -eq '1') {
    New-Shortcut (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Open Source DFIR All in One.lnk') $false $MainArgs
}
Info 'Start Menu: "Open Source DFIR All in One" (plus Administrator and browser-mode versions)'

Set-Content -Path (Join-Path $AppDir 'setup.ok') -Value (Get-Date -Format o)
Step 'Done'
Write-Host '    Open the app, then use Tools > "Install all open-source tools" to download iLEAPP, ALEAPP, GLEAPP,' -ForegroundColor Gray
Write-Host '    Dissect, Volatility 3 and the rest. AI models are a separate, larger download on the same page.' -ForegroundColor Gray
} catch {
    Write-Host ''
    Write-Host "  SETUP FAILED: $_" -ForegroundColor Red
    Write-Host "  Details are in $Log" -ForegroundColor Gray
    Stop-Transcript | Out-Null
    Read-Host '  Press Enter to close'
    exit 1
}
Stop-Transcript | Out-Null
exit 0
