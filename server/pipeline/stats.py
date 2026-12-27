"""Small-sample statistics for the evaluation report. Standard library only."""

from collections import Counter
from math import comb, sqrt
from statistics import NormalDist
from typing import Dict, Iterable, Optional, Sequence, Tuple


def wilson(successes: int, total: int, confidence: float = 0.95) -> Optional[Tuple[float, float]]:
    """Wilson score interval for a proportion."""
    if total == 0:
        return None
    z = NormalDist().inv_cdf(0.5 + confidence / 2)
    p = successes / total
    centre = (p + z * z / (2 * total)) / (1 + z * z / total)
    half = z * sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / (1 + z * z / total)
    return max(0.0, centre - half), min(1.0, centre + half)


def mcnemar_exact(only_a_right: int, only_b_right: int) -> float:
    """Two-sided exact McNemar p-value from the samples on which two systems disagree."""
    n = only_a_right + only_b_right
    if n == 0:
        return 1.0
    k = min(only_a_right, only_b_right)
    return min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n)


def confusion(rows: Iterable[Tuple[str, str]]) -> Dict[str, int]:
    """Count (truth, prediction) pairs. No verdict is wrong for both classes."""
    out = {"TP": 0, "FN": 0, "FP": 0, "TN": 0, "no_verdict": 0}
    for truth, prediction in rows:
        if prediction not in ("Malicious", "Benign"):
            out["no_verdict"] += 1
        if truth == "Malicious":
            out["TP" if prediction == "Malicious" else "FN"] += 1
        else:
            out["TN" if prediction == "Benign" else "FP"] += 1
    return out


def rates(c: Dict[str, int]) -> Dict[str, Optional[float]]:
    def ratio(a: int, b: int) -> Optional[float]:
        return a / b if b else None
    return {"recall": ratio(c["TP"], c["TP"] + c["FN"]), "precision": ratio(c["TP"], c["TP"] + c["FP"]),
            "f1": ratio(2 * c["TP"], 2 * c["TP"] + c["FP"] + c["FN"]), "fpr": ratio(c["FP"], c["FP"] + c["TN"])}


def majority(values: Sequence[str], tie: str) -> str:
    """Most common value. A tie returns `tie`, so the caller decides how to treat it."""
    ranked = Counter(values).most_common()
    if not ranked or (len(ranked) > 1 and ranked[0][1] == ranked[1][1]):
        return tie
    return ranked[0][0]


def agreement(values: Sequence[str]) -> float:
    """Share of repeats that gave the most common answer."""
    return Counter(values).most_common(1)[0][1] / len(values) if values else 0.0
