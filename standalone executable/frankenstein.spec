# PyInstaller spec — build on Windows:  pyinstaller frankenstein.spec
# Produces a one-folder app in dist\Frankenstein AIO\  (share the whole folder).
# -*- mode: python ; coding: utf-8 -*-
import os, sys
from PyInstaller.utils.hooks import collect_submodules, collect_data_files, collect_all

SRC = os.path.abspath(os.path.join(os.getcwd(), '..'))   # repo root (has dfir_aio\)
PKG = os.path.join(SRC, 'dfir_aio')

# App data + runner scripts/vendored tools AS FILES, mirroring the package layout.
datas = [
    (os.path.join(PKG, 'web'),     'dfir_aio/web'),
    (os.path.join(PKG, 'assets'),  'dfir_aio/assets'),
    (os.path.join(PKG, 'modules'), 'dfir_aio/modules'),
    (os.path.join(PKG, 'vendor'),  'dfir_aio/vendor'),
]
binaries = []
hiddenimports = []

# Collect whole packages that PyInstaller under-detects.
#  - pythonnet / clr_loader: pywebview's Windows (.NET) backend needs Python.Runtime.dll
#  - pywebview, flask/werkzeug, cryptography, imaging, parsers
for pkg in ('pythonnet', 'clr_loader', 'webview', 'cryptography', 'werkzeug', 'flask', 'jinja2',
            'pyhindsight', 'rich', 'puremagic', 'keyring', 'xlsxwriter', 'tzdata', 'brotli', 'zstd'):
    try:
        d, b, h = collect_all(pkg)
        datas += d; binaries += b; hiddenimports += h
    except Exception:
        pass
# Force-include EVERY dfir_aio.core submodule. The runner scripts (bundled as data,
# run via the shim) import dfir_aio.core.* dynamically through common.py, so analysis
# can't see them. Enumerate from the filesystem so it does NOT depend on dfir_aio being
# importable at spec-run time (it was not -> collect_submodules returned nothing, so
# core.vfs never got bundled). pathex=[SRC] lets PyInstaller locate each named module.
sys.path.insert(0, SRC)
hiddenimports += ['dfir_aio', 'dfir_aio.core']
_core = os.path.join(PKG, 'core')
if os.path.isdir(_core):
    for _fn in sorted(os.listdir(_core)):
        if _fn.endswith('.py') and _fn != '__init__.py':
            hiddenimports.append('dfir_aio.core.' + _fn[:-3])

for mod in ('PIL', 'pillow_heif', 'Registry', 'yara', 'py7zr', 'google.protobuf', 'pyhindsight'):
    try:
        hiddenimports += collect_submodules(mod)
    except Exception:
        hiddenimports.append(mod)

# pywebview imports these dynamically by platform/at runtime — name them explicitly.
hiddenimports += [
    # E01 path insurance (encryption detection / carving); AI stack (torch/cv2/
    # open_clip/faster_whisper/rapidocr) is intentionally NOT bundled — too large,
    # and only used by optional OCR/image-scoring/Whisper features.
    'Cryptodome', 'numpy',
    'clr', 'bottle', 'proxy_tools', 'typing_extensions',
    'webview.platforms.winforms', 'webview.platforms.edgechromium', 'webview.platforms.mshtml',
    'werkzeug.serving',
    'pyhindsight', 'brotli', 'zstd', 'google.protobuf', 'puremagic', 'xlsxwriter', 'rich', 'keyring',
]
hiddenimports = sorted(set(hiddenimports))

a = Analysis(
    ['run_frankenstein.py'],
    pathex=[SRC],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, [],
    exclude_binaries=True,
    version=os.path.join(os.getcwd(), 'version_info.txt'),
    name='Frankenstein AIO',
    icon=os.path.join(PKG, 'assets', 'app.ico'),
    console=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name='Frankenstein AIO')
