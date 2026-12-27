"""Looks up the attack stage of ATT&CK techniques in the local mitre_attack.json."""

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

STAGES = ("Initial", "Pre-operational", "Operational", "Final")


@lru_cache(maxsize=1)
def _table() -> Dict[str, Dict[str, Any]]:
    entries = json.loads((Path(__file__).parent / "mitre_attack.json").read_text(encoding="utf-8"))
    return {entry["id"].upper(): entry for entry in entries}


def earliest_stage(technique_ids: List[str]) -> Dict[str, Any]:
    """
    Return the earliest attack stage among the given techniques.

    A sub-technique that is not in the table falls back to its parent. The
    result is "unknown", not "benign", when no technique can be found.
    """
    found = []
    for raw in technique_ids:
        technique = str(raw or "").strip().upper()
        entry = _table().get(technique) or _table().get(technique.split(".")[0])
        if entry and entry.get("stage") in STAGES:
            found.append((STAGES.index(entry["stage"]), technique))
    if not found:
        return {"stage": "unknown", "derived_from": []}
    first = min(index for index, _ in found)
    return {"stage": STAGES[first], "derived_from": sorted({t for index, t in found if index == first})}
