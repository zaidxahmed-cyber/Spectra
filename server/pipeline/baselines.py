"""
The configurations that use no LLM. Each one reads the same saved evidence as
the full system, so all of them are compared on identical input.

trivial         signed and in a trusted folder means benign
triage          the three-criteria heuristic flag
rules           any YARA hit in the process dump, or any rule-based indicator
rules_features  the weighted score below
checks_only     the six checks without a model
"""

from typing import Any, Dict, List

from server.pipeline.labels import NO_VERDICT
from server.pipeline.triage import in_trusted_folder

# These weights were set by hand and were never fitted to data. State that in
# the paper, and do not tune them on the test samples.
WEIGHTS = {
    "yara_hit": 6.0, "pe_header": 2.0, "high_entropy_region": 1.5, "rwx_memory": 3.0, "malfind": 5.0,
    "path_deviation": 1.5, "registry_persistence": 2.0, "injection_heuristic": 2.0,
    "hollowing_heuristic": 2.5, "suspicious_network": 1.5,
}
THRESHOLD = 6.0
MIN_INDICATORS = 2
INDICATORS = ("path_deviation", "registry_persistence", "injection_heuristic", "hollowing_heuristic", "suspicious_network")


def _result(malicious: bool, reasons: List[str], **extra: Any) -> Dict[str, Any]:
    return {"prediction": "Malicious" if malicious else "Benign", "reasons": reasons, **extra}


def _not_measured(reason: str) -> Dict[str, Any]:
    return {"prediction": NO_VERDICT, "reasons": [reason]}


def trivial(evidence: Dict[str, Any]) -> Dict[str, Any]:
    path = (evidence.get("process") or {}).get("path") or ""
    status = (evidence.get("signature") or {}).get("status") or "Unknown"
    if not path or status == "Unknown":
        return _not_measured("path or signature is unknown")
    trusted = in_trusted_folder(path)
    return _result(not (trusted and status == "Signed"),
                   [f"signature: {status}", "trusted folder" if trusted else "outside the trusted folders"])


def triage(evidence: Dict[str, Any]) -> Dict[str, Any]:
    result = evidence.get("triage")
    if not result:
        return _not_measured("triage was not recorded")
    return _result(result["flagged"], [name for name, hit in result["criteria"].items() if hit],
                   score=result["score"], band=result.get("band"))


def _features(evidence: Dict[str, Any]) -> Dict[str, Any]:
    return (evidence.get("dump") or {}).get("features") or {}


def rules(evidence: Dict[str, Any]) -> Dict[str, Any]:
    features = _features(evidence)
    if features.get("yara_rules_hit") is None:
        return _not_measured("the process dump was not scanned with YARA")
    reasons = [f"yara:{rule}" for rule in features["yara_rules_hit"]]
    reasons += [name for name in INDICATORS if features.get(name)]
    return _result(bool(reasons), reasons)


def rules_features(evidence: Dict[str, Any]) -> Dict[str, Any]:
    features = _features(evidence)
    if features.get("yara_rules_hit") is None:
        return _not_measured("the process dump was not scanned with YARA")

    memory = (evidence.get("checks") or {}).get("spectra_codeinjection") or {}
    has_memory = memory.get("status") == "ok" and memory.get("source") in ("memory_image", "process_dump")
    regions = [f for f in memory.get("findings", []) if f.get("severity") in ("HIGH", "MEDIUM")] if has_memory else []
    rwx = any("PAGE_EXECUTE_READWRITE" in str(f.get("reason")) for f in regions)

    counts = {
        "yara_hit": len(features["yara_rules_hit"]),
        "pe_header": features.get("pe_headers") or 0,
        "high_entropy_region": features.get("high_entropy_regions") or 0,
        "rwx_memory": int(rwx), "malfind": int(bool(regions)),
        **{name: int(bool(features.get(name))) for name in INDICATORS},
    }
    score = sum(WEIGHTS[name] * count for name, count in counts.items())
    kinds = sum(1 for name in ("path_deviation", "registry_persistence", "injection_heuristic", "suspicious_network",
                               "pe_header", "high_entropy_region") if counts[name])
    malicious = bool(counts["yara_hit"] or counts["malfind"] or (score >= THRESHOLD and kinds >= MIN_INDICATORS))
    return _result(malicious, [f"{name} x{count}" for name, count in counts.items() if count],
                   score=round(score, 2), memory_features="measured" if has_memory else "not measured")


def checks_only(evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Malicious on one HIGH finding, or on MEDIUM findings from two different checks."""
    ran = {name: c for name, c in (evidence.get("checks") or {}).items()
           if name.startswith("spectra_") and c.get("status") == "ok"}
    if not ran:
        return _not_measured("no check ran")
    high = [n for n, c in ran.items() if any(f.get("severity") == "HIGH" for f in c["findings"])]
    medium = [n for n, c in ran.items() if any(f.get("severity") == "MEDIUM" for f in c["findings"])]
    return _result(bool(high) or len(medium) >= 2,
                   [f"{n}: HIGH" for n in high] + [f"{n}: MEDIUM" for n in medium if n not in high],
                   checks_run=len(ran))


RULE_CONFIGS = {"trivial": trivial, "triage": triage, "rules": rules,
                "rules_features": rules_features, "checks_only": checks_only}
