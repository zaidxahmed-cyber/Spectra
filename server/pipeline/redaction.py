"""
Removes secrets and user names from evidence before it goes to a model.

This is pattern matching. It catches common forms of passwords, tokens and keys
in command lines, not every possible secret. docs/THREAT_MODEL.md lists what is
still sent.
"""

import re
from collections import Counter
from typing import Any, Dict, Tuple

_HIDDEN = "<REDACTED>"
_VALUE = r"(?:\"[^\"]*\"|'[^']*'|[^\s;&,\"']+)"

_RULES = (
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)", re.S), _HIDDEN),
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"), _HIDDEN),
    ("api_key", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|A[KS]IA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})"), _HIDDEN),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), _HIDDEN),
    ("auth_header", re.compile(r"(authorization\s*[:=]\s*[\"']?(?:bearer|basic|token)?\s*)[^\s\"']+", re.I), r"\1" + _HIDDEN),
    ("bearer", re.compile(r"(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.I), r"\1" + _HIDDEN),
    ("url_password", re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+(@)", re.I), r"\1" + _HIDDEN + r"\2"),
    ("password", re.compile(
        r"((?<![A-Za-z])(?:password|passwd|passphrase|pwd|pass|secret|client[_-]?secret|api[_-]?key|access[_-]?key|access[_-]?token|token)"
        r"[\"']?\s*[:=]\s*)" + _VALUE, re.I), r"\1" + _HIDDEN),
    ("password", re.compile(
        r"((?<!\S)(?:--?|/)(?:password|passwd|passphrase|pwd|pass|secret|api-?key|access-?token|token|rp)\s+)" + _VALUE, re.I),
     r"\1" + _HIDDEN),
    ("password", re.compile(r"(\b(?:psexec|psexec64|plink|pscp|sshpass|mysql|mysqldump|winexe)(?:\.exe)?[\"']?\s(?:[^\r\n]*?\s)?-pw?\s*)" + _VALUE, re.I),
     r"\1" + _HIDDEN),
    ("password", re.compile(r"(\bcurl(?:\.exe)?\s(?:[^\r\n]*?\s)?(?:-u|--user)\s+[^\s:]+:)[^\s\"']+", re.I), r"\1" + _HIDDEN),
    ("password", re.compile(r"(\bnet1?(?:\.exe)?\s+user\s+\S+\s+)(?![/*])" + _VALUE, re.I), r"\1" + _HIDDEN),
    ("password", re.compile(r"(\bnet1?(?:\.exe)?\s+use\s+(?:\S+\s+)?\\\\\S+\s+)(?![/*])" + _VALUE, re.I), r"\1" + _HIDDEN),
    ("password", re.compile(r"(ConvertTo-SecureString\s+(?:-String\s+)?)(?!\$)" + _VALUE, re.I), r"\1" + _HIDDEN),
    ("email", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), "<EMAIL>"),
)

_PROFILE = re.compile(r"((?:\\|/)(?:users|documents and settings)(?:\\|/)+)([^\\/:*?\"<>|\r\n]+)", re.I)
_SHARED_PROFILES = {"public", "default", "all users", "default user"}
_SYSTEM_ACCOUNTS = {"system", "local service", "network service", "trustedinstaller"}
_OWNER_KEYS = {"owner", "username", "user", "usersession"}


def redact_text(text: str, counts: Counter) -> str:
    for kind, pattern, replacement in _RULES:
        text, hits = pattern.subn(replacement, text)
        if hits:
            counts[kind] += hits

    def hide_profile(match):
        if match.group(2).lower() in _SHARED_PROFILES or match.group(2) == "<USER>":
            return match.group(0)
        counts["user_name"] += 1
        return match.group(1) + "<USER>"

    return _PROFILE.sub(hide_profile, text)


def _redact_owner(value: str, counts: Counter) -> str:
    account = value.replace("/", "\\").rsplit("\\", 1)[-1].strip().lower()
    if account in _SYSTEM_ACCOUNTS or account in ("", "n/a", "unknown", "<user>"):
        return value
    counts["user_name"] += 1
    return "<USER>"


def redact(value: Any) -> Tuple[Any, Dict[str, int]]:
    """Return a redacted copy of a JSON-like value and how many items were hidden, by kind."""
    counts: Counter = Counter()

    def walk(item: Any, key: str = "") -> Any:
        if isinstance(item, dict):
            return {k: walk(v, str(k)) for k, v in item.items()}
        if isinstance(item, (list, tuple)):
            return [walk(v, key) for v in item]
        if isinstance(item, str):
            if key.lower() in _OWNER_KEYS:
                return _redact_owner(item, counts)
            return redact_text(item, counts)
        return item

    return walk(value), dict(counts)
