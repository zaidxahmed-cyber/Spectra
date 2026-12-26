# -*- mode: python ; coding: utf-8 -*-

block_cipher = None

# List all data files to bundle
added_files = [
    ('dist/spa', 'dist/spa'),
    ('tools', 'tools'),
    ('public', 'public'),
    ('server', 'server'),
    ('custom plugins', 'custom plugins'),
]

# Bundle Magnet RAM Capture if present — required for RAM acquisition in DFIR Agent
import os
_mrc = os.path.join(os.path.dirname(SPEC), 'MRCv120 (1).exe')
if os.path.exists(_mrc):
    added_files.append(('MRCv120 (1).exe', '.'))


# Collect entire anthropic package (hiddenimports alone is insufficient)
import sys
sys.path.insert(0, SPECPATH)
from PyInstaller.utils.hooks import collect_all, collect_submodules
anthropic_datas, anthropic_binaries, anthropic_hiddenimports = collect_all('anthropic')
added_files += anthropic_datas

# spectra.exe --vol runs Volatility 3, which finds its plugins by scanning its own folders
vol_datas, vol_binaries, vol_hiddenimports = collect_all('volatility3', include_py_files=True)
added_files += vol_datas

a = Analysis(
    ['desktop_app.py'],
    pathex=[],
    binaries=anthropic_binaries + vol_binaries,
    datas=added_files,
    hiddenimports=anthropic_hiddenimports + vol_hiddenimports + collect_submodules('server') + [
        # Loaded at run time by the files in 'custom plugins'
        'winreg',
        'flask',
        'flask_cors',
        'flask_socketio',
        'gevent',
        'geventwebsocket',
        'engineio.async_drivers.gevent',
        'engineio.async_drivers.threading',
        'psutil',
        'wmi',
        'pythoncom',
        'pywintypes',
        'win32crypt',
        'yara',
        'pefile',
        'capstone',
        'webview',
        'openai',
        'ctypes',
        'ctypes.wintypes',
        'requests',
        'urllib3',
        'pathlib',
        'jsonschema',
        'referencing',
        'jsonschema_specifications',
        'rpds',
        'jaraco.text',
        'jaraco.functools',
        'jaraco.context',
        'jaraco.collections',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'torch', 'torchvision', 'torchaudio',
        'tensorflow', 'keras',
        'sklearn', 'scikit-learn',
        'pandas', 'numpy',
        'scipy', 'sympy',
        'matplotlib', 'seaborn',
        'transformers', 'datasets',
        'onnxruntime', 'onnx',
        'numba', 'llvmlite',
        'nltk', 'spacy',
        'PIL', 'pillow',
        'cv2', 'opencv',
        'sqlalchemy',
        'pytest', 'py',
        'IPython', 'jupyter',
        'tensorboard', 'tensorboardX',
        'openpyxl', 'xlrd',
        'lxml', 'bs4', 'beautifulsoup4',
    ],
    win_no_prefer_redirects=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='spectra',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    icon='public/spectra-logo.ico',
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=False,
)
