"""
Saved API keys, encrypted with the Windows Data Protection API (DPAPI).

Only the same Windows user on the same computer can decrypt them. If DPAPI is
not there, a key is not saved at all: it is never written in plain text.
"""

import base64
import logging
import os
from pathlib import Path

from server import config

try:
    import win32crypt
except ImportError:  # not Windows, or pywin32 is missing
    win32crypt = None

logger = logging.getLogger(__name__)

ENV_NAMES = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}


class KeyStoreError(RuntimeError):
    """The key could not be saved safely."""


def _path(provider: str) -> Path:
    if provider not in ENV_NAMES:
        raise KeyStoreError(f"{provider} does not use an API key")
    return config.ANALYSIS_DIR / "config" / f"{provider}_api.bin"


def save(provider: str, key: str) -> None:
    path = _path(provider)
    if win32crypt is None:
        raise KeyStoreError("Windows secure storage (DPAPI) is not available, so the key was not saved. "
                            f"Put {ENV_NAMES[provider]}=your key in the .env file and start SPECTRA again.")
    secret = win32crypt.CryptProtectData(key.strip().encode("utf-8"), "SPECTRA", None, None, None, 0)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(base64.b64encode(secret).decode("ascii"), encoding="ascii")


def _old_plain_key(text: str) -> str:
    """Older versions could save a key without encryption. Return it, or "" if the text is not one."""
    if text.startswith("sk-"):
        return text
    if text.startswith("b64:"):
        text = text[4:]
    try:
        plain = base64.b64decode(text).decode("utf-8").strip()
    except ValueError:
        return ""
    return plain if plain.startswith("sk-") else ""


def _load_saved(provider: str) -> str:
    path = _path(provider)
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    old = _old_plain_key(text)
    if old:
        try:
            save(provider, old)
        except KeyStoreError:
            path.unlink()
            logger.warning("Deleted an unencrypted %s key that an older version had saved. Enter it again.", provider)
            return ""
        return old
    if win32crypt is None:
        return ""
    try:
        return win32crypt.CryptUnprotectData(base64.b64decode(text), None, None, None, 0)[1].decode("utf-8")
    except Exception:  # pywintypes.error: another user or computer encrypted it
        logger.warning("The saved %s key cannot be decrypted by this Windows user. Enter it again.", provider)
        return ""


def load(provider: str) -> str:
    """The key from the environment or .env, else the saved one, else ""."""
    if provider not in ENV_NAMES:
        return ""
    return os.getenv(ENV_NAMES[provider], "").strip() or _load_saved(provider)


def clear(provider: str) -> None:
    _path(provider).unlink(missing_ok=True)
