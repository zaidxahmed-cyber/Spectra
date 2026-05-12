"""
SPECTRA Agent 1 — Feature Explainer
Transforms raw Volatility regex features into natural-language explanations
grounded in known fileless malware behavior patterns.

Replaces the fine-tuned Llama2-13B with QLoRA from the original Argus paper.
"""

import json
import logging
import time
from typing import Any, Dict, List, Optional

from server.agents.client import call_llm_json
from server.agents.prompts import EXPLAINER_SYSTEM, EXPLAINER_USER_TEMPLATE

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────────────
# Pydantic-style validation (pure stdlib — no pydantic dep needed)
# ─────────────────────────────────────────────────────────────────────────────

VALID_CATEGORIES = {"execution_path", "registry", "injection", "network", "parent_child", "hollow"}
VALID_RISKS = {"low", "medium", "high"}


def _validate_explained_feature(feat: Dict[str, Any]) -> Dict[str, Any]:
    """Normalise and validate a single explained feature entry."""
    return {
        "raw": str(feat.get("raw", "")),
        "category": feat.get("category", "execution_path") if feat.get("category") in VALID_CATEGORIES else "execution_path",
        "explanation": str(feat.get("explanation", "")),
        "matches_family": feat.get("matches_family") or None,
        "risk": feat.get("risk", "low") if feat.get("risk") in VALID_RISKS else "low",
    }


def _validate_response(raw_json: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract and validate the explained_features list from the LLM response."""
    features = raw_json.get("explained_features")
    if not isinstance(features, list):
        raise ValueError(f"'explained_features' key missing or not a list in LLM response")
    return [_validate_explained_feature(f) for f in features if isinstance(f, dict)]


# ─────────────────────────────────────────────────────────────────────────────
# Feature flattening — converts the raw feature dict into a clean list
# ─────────────────────────────────────────────────────────────────────────────

def _build_raw_feature_list(raw_features: Dict[str, Any]) -> List[Dict[str, str]]:
    """
    Convert the structured feature dict (from extract_volatility_features)
    into a flat list of {category, value} dicts for the LLM prompt.
    """
    items: List[Dict[str, str]] = []

    category_map = {
        "execution_paths": "execution_path",
        "registry_keys":   "registry",
        "vad_protection":  "injection",
        "urls":            "network",
        "src_ips":         "network",
        "dst_ips":         "network",
    }

    for key, category in category_map.items():
        values = raw_features.get(key, [])
        if isinstance(values, list):
            for v in values:
                if v:
                    items.append({"category": category, "value": str(v)})
        elif isinstance(values, str) and values:
            items.append({"category": category, "value": values})

    # Additional heuristic fields
    for field in ("parent_anomaly", "exec_path_deviation", "injection_heuristic",
                  "hollowing_heuristic", "network_heuristic"):
        entry = raw_features.get(field)
        if isinstance(entry, dict) and any(entry.get(k) for k in ("anomaly", "deviation", "injection", "hollowing", "network_suspicious")):
            reason = entry.get("reason") or str(entry)
            cat = {
                "parent_anomaly": "parent_child",
                "exec_path_deviation": "execution_path",
                "injection_heuristic": "injection",
                "hollowing_heuristic": "hollow",
                "network_heuristic": "network",
            }.get(field, "execution_path")
            items.append({"category": cat, "value": reason})

    return items


# ─────────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────────

def explain_features(
    api_key: str,
    pid: int,
    process_name: str,
    raw_features: Dict[str, Any],
    max_retries: int = 3,
) -> List[Dict[str, Any]]:
    """
    Run Agent 1 — Feature Explainer.

    Args:
        api_key:       Claude or OpenAI API key.
        pid:           Process ID being analysed.
        process_name:  Process name (e.g. "mshta.exe").
        raw_features:  Dict from extract_volatility_features() or build_volatility_text_from_proc().
        max_retries:   Number of retry attempts on validation failure.

    Returns:
        List of explained feature dicts, each with keys:
        raw, category, explanation, matches_family, risk.
    """
    feature_list = _build_raw_feature_list(raw_features)

    if not feature_list:
        logger.info(f"No raw features to explain for PID {pid}")
        return []

    features_json = json.dumps(feature_list, indent=2)
    user_msg = EXPLAINER_USER_TEMPLATE.format(
        pid=pid,
        process_name=process_name,
        features_json=features_json,
    )

    last_err: Optional[Exception] = None
    for attempt in range(max_retries):
        try:
            t0 = time.time()
            response = call_llm_json(api_key, EXPLAINER_SYSTEM, user_msg, max_tokens=4096, temperature=0.1)
            latency_ms = int((time.time() - t0) * 1000)
            explained = _validate_response(response)
            logger.info(f"Agent 1 explained {len(explained)} features for PID {pid} in {latency_ms}ms")
            return explained
        except Exception as exc:
            last_err = exc
            logger.warning(f"Agent 1 attempt {attempt + 1} failed for PID {pid}: {exc}")

    logger.error(f"Agent 1 failed for PID {pid} after {max_retries} attempts: {last_err}")
    return []
