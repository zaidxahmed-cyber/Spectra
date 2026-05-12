"""
SPECTRA Agent 2 — Stage Classifier
Classifies the attack stage of a suspicious process using explained features
and MITRE ATT&CK RAG context.

Replaces the fine-tuned BERT-MLP classifier from the original Argus paper.
Attack stages (from the paper):
  Initial → Pre-operational → Operational → Final
"""

import json
import logging
import time
from typing import Any, Dict, List, Optional

from server.agents.client import call_llm_json
from server.agents.prompts import CLASSIFIER_SYSTEM, CLASSIFIER_USER_TEMPLATE

logger = logging.getLogger(__name__)

# Valid stage labels (aligned with the Argus paper taxonomy)
VALID_STAGES = {"Initial", "Pre-operational", "Operational", "Final", "benign"}

# Stage ordering for display / DB storage
STAGE_ORDER = {
    "Initial": 1,
    "Pre-operational": 2,
    "Operational": 3,
    "Final": 4,
    "benign": 0,
}


# ─────────────────────────────────────────────────────────────────────────────
# Validation
# ─────────────────────────────────────────────────────────────────────────────

def _validate_classification(raw_json: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and normalise the classifier response."""
    stage = raw_json.get("stage", "benign")
    if stage not in VALID_STAGES:
        # Try case-insensitive match
        for valid in VALID_STAGES:
            if valid.lower() == str(stage).lower():
                stage = valid
                break
        else:
            stage = "benign"

    confidence = raw_json.get("confidence", 0.0)
    try:
        confidence = float(confidence)
        confidence = max(0.0, min(1.0, confidence))
    except (TypeError, ValueError):
        confidence = 0.0

    techniques = raw_json.get("matched_techniques", [])
    if not isinstance(techniques, list):
        techniques = []
    techniques = [str(t) for t in techniques if t]

    return {
        "stage": stage,
        "confidence": round(confidence, 3),
        "matched_techniques": techniques,
        "reasoning": str(raw_json.get("reasoning", "")),
        "recommended_action": str(raw_json.get("recommended_action", "")),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────────────────────

def classify_stage(
    api_key: str,
    pid: int,
    explained_features: List[Dict[str, Any]],
    mitre_context: List[Dict[str, Any]],
    max_retries: int = 3,
) -> Dict[str, Any]:
    """
    Run Agent 2 — Stage Classifier.

    Args:
        api_key:            Claude or OpenAI API key.
        pid:                Process ID being analysed.
        explained_features: Output from Agent 1 (explain_features).
        mitre_context:      Top-k MITRE entries from the RAG retriever.
        max_retries:        Number of retry attempts on validation failure.

    Returns:
        Dict with keys: stage, confidence, matched_techniques, reasoning,
        recommended_action.
        Falls back to {"stage": "benign", "confidence": 0.0, ...} on failure.
    """
    if not explained_features:
        return {
            "stage": "benign",
            "confidence": 0.0,
            "matched_techniques": [],
            "reasoning": "No features provided for classification.",
            "recommended_action": "Continue monitoring.",
        }

    explained_json = json.dumps(explained_features, indent=2)
    mitre_json = json.dumps(mitre_context, indent=2)

    user_msg = CLASSIFIER_USER_TEMPLATE.format(
        pid=pid,
        explained_features_json=explained_json,
        mitre_context_json=mitre_json,
    )

    last_err: Optional[Exception] = None
    for attempt in range(max_retries):
        try:
            t0 = time.time()
            response = call_llm_json(api_key, CLASSIFIER_SYSTEM, user_msg, max_tokens=2048, temperature=0.1)
            latency_ms = int((time.time() - t0) * 1000)
            result = _validate_classification(response)
            logger.info(
                f"Agent 2 classified PID {pid} → stage={result['stage']} "
                f"confidence={result['confidence']} in {latency_ms}ms"
            )
            return result
        except Exception as exc:
            last_err = exc
            logger.warning(f"Agent 2 attempt {attempt + 1} failed for PID {pid}: {exc}")

    logger.error(f"Agent 2 failed for PID {pid} after {max_retries} attempts: {last_err}")
    return {
        "stage": "benign",
        "confidence": 0.0,
        "matched_techniques": [],
        "reasoning": f"Classification failed: {last_err}",
        "recommended_action": "Manual review required.",
    }
