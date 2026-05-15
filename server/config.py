"""
SPECTRA Configuration
=====================
API settings, paths, and LLM keys
"""

import os
import sys
from pathlib import Path

# API Configuration
API_PORT = int(os.getenv("API_PORT", "5001"))
API_HOST = os.getenv("API_HOST", "0.0.0.0")
DEBUG = os.getenv("DEBUG", "False").lower() == "true"
CORS_ORIGINS = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:5001").split(",")

# OpenAI API Configuration — set OPENAI_API_KEY in your environment or a local .env file
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
OPENAI_MODEL = "gpt-4o"


def _find_project_root() -> Path:
    """Locate the SPECTRA project root regardless of cwd or bundle layout.

    Searches upward from this file (or sys.executable when frozen) for an
    indicator file (package.json or client/) so SpectraAnalysis is always
    placed at the real project root — never under dist/ or a temp dir.
    """
    if getattr(sys, 'frozen', False):
        start = Path(sys.executable).resolve().parent
    else:
        start = Path(__file__).resolve().parent
    for candidate in [start, *start.parents]:
        if (candidate / "package.json").exists() or (candidate / "client").is_dir():
            # If we landed inside dist/, bubble out one more level
            if candidate.name == "dist" and candidate.parent.exists():
                return candidate.parent
            return candidate
    return start


PROJECT_ROOT = _find_project_root()

# Analysis Directory — pinned to <project root>/SpectraAnalysis
ANALYSIS_DIR = PROJECT_ROOT / "SpectraAnalysis"
ANALYSIS_DIR.mkdir(parents=True, exist_ok=True)

# Canonical subfolders
PROCESSES_DIR = ANALYSIS_DIR / "Processes"
DUMPS_DIR = ANALYSIS_DIR / "Dumps"
RESULTS_DIR = ANALYSIS_DIR / "Results"
MEMORY_IMAGES_DIR = ANALYSIS_DIR / "MemoryImages"
for _d in (PROCESSES_DIR, DUMPS_DIR, RESULTS_DIR, MEMORY_IMAGES_DIR):
    _d.mkdir(parents=True, exist_ok=True)

# Volatility paths
VOLATILITY_PATH = os.getenv("VOLATILITY_PATH", "volatility3")
PROCDUMP_PATH = os.getenv("PROCDUMP_PATH", "procdump64.exe")

# Cache settings
CACHE_DIR = ANALYSIS_DIR / "cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)

# Logging
LOG_DIR = ANALYSIS_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)

def get_resource_path(filename: str) -> str:
    """Get path to a resource file."""
    base = Path(__file__).parent.parent
    return str(base / filename)
