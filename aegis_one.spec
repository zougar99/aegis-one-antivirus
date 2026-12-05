# PyInstaller build spec for Aegis One.
#
# Two things this spec gets right that a naive `pyinstaller --onefile gui.py`
# does not:
#
# 1. **The config/ and assets/ folders are data, not Python.** The app reads
#    config/app_config.json, writes the SQLite DB next to it, and loads the
#    .ico/.png brand assets at runtime. Bundled with `datas`, they survive
#    into the frozen build.
#
# 2. **One-dir, not one-file, for the default build.** One-file re-extracts a
#    ~90 MB archive to %TEMP% on every launch: 1-3 s of startup and a real
#    antivirus false-positive magnet (self-extracting exe). The build script
#    produces one-dir by default and can switch to one-file explicitly.
#
# Build:
#     pyinstaller aegis_one.spec --noconfirm
# Output:
#     dist/AegisOne/AegisOne.exe   (one-dir, recommended)
#     dist/AegisOne.exe            (one-file, --onefile env var)

import os
import sys

ROOT = os.path.abspath(os.getcwd())
# CRITICAL: the package lives in src/, and collect_submodules() imports by name.
# Without src/ on sys.path it silently returns [] and the frozen app crashes at
# first page build with "No module named aegis_one.ui.pages...". Verified: it
# returns 0 modules before this line and 49 after.
for _p in (ROOT, os.path.join(ROOT, "src")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from PyInstaller.utils.hooks import collect_submodules  # noqa: E402  (needs src/ on path above)

ONEFILE = os.environ.get("AEGIS_ONEFILE", "0") == "1"

# ---- data files ------------------------------------------------------------
datas = [
    (os.path.join(ROOT, "assets"), "assets"),
    (os.path.join(ROOT, "docs"), "docs"),
]
# Ship the *default* config, never the developer's local app_config.json: that
# file is gitignored user state (it holds their own settings) and does not exist
# on a CI runner. config.py falls back to its _DEFAULTS when the file is absent,
# and writes app_config.json on first save.
_default_cfg = os.path.join(ROOT, "config", "app_config.default.json")
if os.path.isfile(_default_cfg):
    datas.append((_default_cfg, "config"))
    datas.append((_default_cfg, os.path.join("config", "app_config.json")))
# optional config files that make the app nicer but must not break the build
for name in ("threat_intel.json", "exclusions.json"):
    path = os.path.join(ROOT, "config", name)
    if os.path.isfile(path):
        datas.append((path, "config"))

# ---- hidden imports --------------------------------------------------------
# Modules imported by string (CLI dispatch, optional backends) so PyInstaller's
# static analysis cannot see them.
hiddenimports = []
for pkg in ("aegis_one",):
    hiddenimports += collect_submodules(pkg)
hiddenimports += [
    "database_manager",
    "deep_system_scan",
    "scan_orchestrator",
    "quarantine_manager",
    "quarantine_crypto",
    "verdicts",
    "threat_intel",
    "archive_inspector",
    "persistence_audit",
    "vuln_scan",
    "file_integrity",
    "schedule_runner",
    "settings_panel",
    "aegis_log",
]

# ---- excludes: shrink the bundle by dropping things we never import --------
excludes = [
    "tkinter", "test", "unittest", "pydoc", "doctest", "email",
    "http", "xml", "xmlrpc", "pdb", "distutils", "setuptools", "pip",
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.Qt3D*",
    "PySide6.QtQml", "PySide6.QtQuick", "PySide6.QtMultimedia",
    "PySide6.QtDesigner", "PySide6.QtHelp", "PySide6.QtSql",
    "PySide6.QtBluetooth", "PySide6.QtNfc", "PySide6.QtPositioning",
    "PySide6.QtSensors", "PySide6.QtSerialPort", "PySide6.QtTest",
    "matplotlib", "numpy", "pandas", "scipy", "PIL",
]

a = Analysis(
    [os.path.join(ROOT, "run_pyside6_ui.py")],
    pathex=[ROOT, os.path.join(ROOT, "src")],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=1,
)

pyz = PYZ(a.pure, a.zipped_data)

icon = os.path.join(ROOT, "assets", "icons", "aegis-one.ico")
version_file = os.path.join(ROOT, "packaging", "version_info.txt")

exe_kwargs = dict(
    name="AegisOne",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,            # UPX packing is a common AV false-positive trigger
    console=False,        # GUI app: no console window
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=icon if os.path.isfile(icon) else None,
    version=version_file if os.path.isfile(version_file) else None,
)

if ONEFILE:
    exe = EXE(
        pyz, a.scripts, a.binaries, a.datas, [],
        exclude_binaries=False, **exe_kwargs,
    )
else:
    exe = EXE(pyz, a.scripts, [], exclude_binaries=True, **exe_kwargs)
    coll = COLLECT(
        exe, a.binaries, a.datas,
        strip=False, upx=False, name="AegisOne",
    )
