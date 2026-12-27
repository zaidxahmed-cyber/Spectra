"""Paths and server settings. The model is chosen in server/agents/client.py."""

import os
import sys
from pathlib import Path

# The code. Inside spectra.exe this is a temporary folder.
PROJECT_FILES = Path(__file__).resolve().parent.parent


def _data_root() -> Path:
    """Where results and .env are: the project folder, also for dist/spectra.exe, or the folder that holds the exe."""
    if not getattr(sys, "frozen", False):
        return PROJECT_FILES
    folder = Path(sys.executable).resolve().parent
    return folder.parent if (folder.parent / "package.json").exists() else folder


PROJECT_ROOT = _data_root()

try:
    from dotenv import load_dotenv
    load_dotenv(PROJECT_ROOT / ".env")
except ImportError:
    pass

API_PORT = int(os.getenv("API_PORT", "5001"))
API_HOST = os.getenv("API_HOST", "127.0.0.1")  # the API has no login, keep it off the network
CORS_ORIGINS = os.getenv("CORS_ORIGINS", f"http://localhost:8080,http://localhost:{API_PORT},http://127.0.0.1:{API_PORT}").split(",")

ANALYSIS_DIR = Path(os.getenv("SPECTRA_DATA") or PROJECT_ROOT / "SpectraAnalysis")
PROCESSES_DIR = ANALYSIS_DIR / "Processes"
DUMPS_DIR = ANALYSIS_DIR / "Dumps"
RESULTS_DIR = ANALYSIS_DIR / "Results"
MEMORY_IMAGES_DIR = ANALYSIS_DIR / "MemoryImages"
for _folder in (PROCESSES_DIR, DUMPS_DIR, RESULTS_DIR, MEMORY_IMAGES_DIR):
    _folder.mkdir(parents=True, exist_ok=True)

PROCDUMP_PATH = os.getenv("PROCDUMP_PATH", str(PROJECT_FILES / "tools" / "procdump.exe"))
PROCDUMP_TIMEOUT = 180
