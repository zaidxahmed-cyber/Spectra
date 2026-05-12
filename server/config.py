"""
SPECTRA Configuration
=====================
API settings, paths, and LLM keys
"""

import os
from pathlib import Path

# API Configuration
API_PORT = int(os.getenv("API_PORT", "5001"))
API_HOST = os.getenv("API_HOST", "0.0.0.0")
DEBUG = os.getenv("DEBUG", "False").lower() == "true"
CORS_ORIGINS = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://localhost:5001").split(",")

# OpenAI API Configuration (using provided key)
OPENAI_API_KEY = "OPENAI_KEY_REMOVED"
OPENAI_MODEL = "gpt-4o"

# Analysis Directory (project-local, not C: drive)
ANALYSIS_DIR = Path(os.getcwd()) / "SpectraAnalysis"
ANALYSIS_DIR.mkdir(parents=True, exist_ok=True)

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
