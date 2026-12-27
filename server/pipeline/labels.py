"""
The one place where a model answer becomes a verdict.

raw label   what the model said: MALICIOUS, SUSPICIOUS, INCONCLUSIVE, BENIGN,
            or NO_VERDICT when the reply could not be read
lenient     the paper's binary rule: everything except BENIGN is Malicious
strict      only MALICIOUS is Malicious

NO_VERDICT is never turned into Benign or Malicious. The report counts it as
wrong for both classes, so a failed call cannot raise a score.
"""

import re
from typing import Any, Dict

MALICIOUS, SUSPICIOUS, INCONCLUSIVE, BENIGN = LABELS = ("MALICIOUS", "SUSPICIOUS", "INCONCLUSIVE", "BENIGN")
NO_VERDICT = "NO_VERDICT"

_ALIASES = {
    "CLEAN": BENIGN, "LIKELY BENIGN": BENIGN, "NOT MALICIOUS": BENIGN, "NON MALICIOUS": BENIGN,
    "LIKELY CONVENTIONAL": BENIGN,
    "FILELESS CONFIRMED": MALICIOUS, "LIKELY MALICIOUS": SUSPICIOUS, "POTENTIALLY MALICIOUS": SUSPICIOUS,
    "FILELESS SUSPECTED": SUSPICIOUS, "UNKNOWN": INCONCLUSIVE,
}


def parse_label(value: Any) -> str:
    """Read a label by exact match. Substring tests would read "NOT MALICIOUS" as malicious."""
    text = " ".join(re.sub(r"[^A-Z]+", " ", str(value or "").upper()).split())
    return text if text in LABELS else _ALIASES.get(text, NO_VERDICT)


def lenient(label: str) -> str:
    return {NO_VERDICT: NO_VERDICT, BENIGN: "Benign"}.get(label, "Malicious")


def strict(label: str) -> str:
    return {NO_VERDICT: NO_VERDICT, MALICIOUS: "Malicious"}.get(label, "Benign")


def describe(value: Any) -> Dict[str, str]:
    label = parse_label(value)
    return {"raw_label": label, "model_text": str(value or ""), "lenient": lenient(label), "strict": strict(label)}
