"""
SPECTRA MITRE ATT&CK RAG Retriever
Keyword-based retrieval over the local mitre_attack.json knowledge base.

Option A (lightweight) — no ML dependencies.
Tokenises query text, scores MITRE entries by keyword overlap, returns top-k.
"""

import json
import logging
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# Knowledge base loading
# ─────────────────────────────────────────────────────────────────────────────

_KB_PATH = Path(__file__).parent / "mitre_attack.json"

# Cache for previously retrieved query results
_CACHE: Dict[str, List[Dict[str, Any]]] = {}


@lru_cache(maxsize=1)
def _load_kb() -> List[Dict[str, Any]]:
    """Load and cache the MITRE ATT&CK knowledge base from disk."""
    try:
        with _KB_PATH.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        logger.info(f"Loaded {len(data)} MITRE ATT&CK entries from {_KB_PATH}")
        return data
    except Exception as exc:
        logger.error(f"Failed to load MITRE KB from {_KB_PATH}: {exc}")
        return []


# ─────────────────────────────────────────────────────────────────────────────
# Tokenisation
# ─────────────────────────────────────────────────────────────────────────────

_STOP_WORDS = {
    "the", "a", "an", "is", "are", "was", "were", "be", "been",
    "being", "have", "has", "had", "do", "does", "did", "will",
    "would", "could", "should", "may", "might", "must", "can",
    "to", "of", "in", "for", "on", "with", "at", "by", "from",
    "and", "or", "not", "this", "that", "it", "its", "as",
}


def _tokenise(text: str) -> List[str]:
    """Lowercase, extract alphanumeric+dot tokens, remove stop words."""
    tokens = re.findall(r"[a-z0-9][\w.]*", text.lower())
    return [t for t in tokens if t not in _STOP_WORDS and len(t) > 1]


def _score_entry(entry: Dict[str, Any], query_tokens: List[str]) -> int:
    """
    Score a MITRE entry against query tokens.
    Keywords get weight 3, name gets weight 2, description/tactic get weight 1.
    """
    score = 0
    query_set = set(query_tokens)

    # Weight 3: keyword matches
    for kw in entry.get("keywords", []):
        kw_tokens = _tokenise(kw)
        if any(t in query_set for t in kw_tokens):
            score += 3

    # Weight 2: name matches
    for t in _tokenise(entry.get("name", "")):
        if t in query_set:
            score += 2

    # Weight 1: description matches
    for t in _tokenise(entry.get("description", "")):
        if t in query_set:
            score += 1

    # Weight 1: tactic matches
    for t in _tokenise(entry.get("tactic", "")):
        if t in query_set:
            score += 1

    return score


# ─────────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────────

def retrieve(
    query_text: str,
    top_k: int = 8,
    min_score: int = 1,
) -> List[Dict[str, Any]]:
    """
    Retrieve the top-k most relevant MITRE ATT&CK entries for the given query.

    Args:
        query_text: Free-form text (explained features, process info, etc.).
        top_k:      Maximum number of entries to return.
        min_score:  Minimum relevance score to include an entry.

    Returns:
        List of MITRE entry dicts sorted by relevance (highest first).
        Each dict contains: id, name, description, tactic, stage, keywords.
    """
    cache_key = f"{query_text[:200]}:{top_k}:{min_score}"
    if cache_key in _CACHE:
        return _CACHE[cache_key]

    kb = _load_kb()
    if not kb:
        return []

    query_tokens = _tokenise(query_text)
    if not query_tokens:
        return []

    scored = [
        (entry, _score_entry(entry, query_tokens))
        for entry in kb
    ]
    scored = [(e, s) for e, s in scored if s >= min_score]
    scored.sort(key=lambda x: x[1], reverse=True)

    results = [entry for entry, _ in scored[:top_k]]
    _CACHE[cache_key] = results

    logger.debug(f"MITRE retrieval: {len(results)} entries for query (first 80 chars): {query_text[:80]}")
    return results


def retrieve_by_techniques(technique_ids: List[str]) -> List[Dict[str, Any]]:
    """
    Retrieve MITRE entries by specific technique IDs.

    Args:
        technique_ids: List of MITRE technique IDs (e.g. ["T1059.001", "T1112"]).

    Returns:
        List of matching MITRE entry dicts.
    """
    kb = _load_kb()
    id_set = {tid.upper() for tid in technique_ids}
    return [e for e in kb if e.get("id", "").upper() in id_set]


def retrieve_for_features(
    explained_features: List[Dict[str, Any]],
    top_k: int = 8,
) -> List[Dict[str, Any]]:
    """
    Retrieve MITRE context from explained features produced by Agent 1.

    Args:
        explained_features: Output list from explain_features().
        top_k:              Maximum number of entries to return.

    Returns:
        List of relevant MITRE entry dicts.
    """
    # Build query text from all explained feature fields
    parts: List[str] = []
    for feat in explained_features:
        parts.append(feat.get("raw", ""))
        parts.append(feat.get("explanation", ""))
        if feat.get("matches_family"):
            parts.append(feat["matches_family"])
        parts.append(feat.get("category", ""))

    query_text = " ".join(p for p in parts if p)
    return retrieve(query_text, top_k=top_k)


STAGES = ("Initial", "Pre-operational", "Operational", "Final")


def earliest_stage(technique_ids: List[str]) -> Dict[str, Any]:
    """
    Return the earliest attack stage among the given techniques.

    A sub-technique that is not in the table falls back to its parent. The
    result is "unknown", not "benign", when no technique can be found.
    """
    table = {e.get("id", "").upper(): e for e in _load_kb()}
    found = []
    for raw in technique_ids:
        technique = str(raw or "").strip().upper()
        entry = table.get(technique) or table.get(technique.split(".")[0])
        if entry and entry.get("stage") in STAGES:
            found.append((STAGES.index(entry["stage"]), technique))
    if not found:
        return {"stage": "unknown", "derived_from": []}
    first = min(index for index, _ in found)
    return {"stage": STAGES[first], "derived_from": sorted({t for index, t in found if index == first})}
