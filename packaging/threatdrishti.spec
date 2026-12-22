# PyInstaller spec: a folder build (not one-file: it starts faster and virus scanners are calmer).
#   pyinstaller packaging/threatdrishti.spec --noconfirm
# Run from the repo root. packaging/build_windows.ps1 does this and then copies data\ and
# evaluation\fixtures\ next to the exe, which is where backend/app/config.py expects them.
import os

from PyInstaller.utils.hooks import collect_submodules

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))  # SPECPATH is the packaging folder

block_cipher = None

hidden = (
    collect_submodules("app")
    + collect_submodules("uvicorn")
    + collect_submodules("sqlalchemy.dialects.sqlite")
    + ["websockets", "httptools", "h11", "anyio._backends._asyncio", "pydantic_settings", "yaml"]
)

a = Analysis(
    [os.path.join(ROOT, "packaging", "launcher.py")],
    pathex=[os.path.join(ROOT, "backend"), os.path.join(ROOT, "packaging")],
    datas=[(os.path.join(ROOT, "backend", "app", "tools", "data"), "app/tools/data")],
    hiddenimports=hidden,
    excludes=["tkinter", "matplotlib", "pytest", "ruff"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="ThreatDrishti",
    console=False,
    disable_windowed_traceback=False,
)
coll = COLLECT(exe, a.binaries, a.datas, name="ThreatDrishti")
