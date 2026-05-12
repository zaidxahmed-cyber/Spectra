"""
SPECTRA SQLite Detection Store
Persists detection results and agent call telemetry to a local SQLite database.
The DB file is created at SpectraAnalysis/spectra.db on first use.
"""

import json
import logging
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

_lock = threading.Lock()
_db_path: Optional[Path] = None


# ─────────────────────────────────────────────────────────────────────────────
# Initialisation
# ─────────────────────────────────────────────────────────────────────────────

def _get_db_path() -> Path:
    """Resolve the DB path. Uses SpectraAnalysis in user home or CWD."""
    global _db_path
    if _db_path is not None:
        return _db_path

    # Try to import config for ANALYSIS_DIR
    try:
        from server import config
        base = Path(str(config.ANALYSIS_DIR))
    except Exception:
        base = Path(os.environ.get("USERPROFILE", "C:\\")) / "SpectraAnalysis"

    base.mkdir(parents=True, exist_ok=True)
    _db_path = base / "spectra.db"
    return _db_path


def _get_schema_sql() -> str:
    schema_path = Path(__file__).parent / "schema.sql"
    try:
        return schema_path.read_text(encoding="utf-8")
    except Exception:
        # Inline fallback schema
        return """
        CREATE TABLE IF NOT EXISTS detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL, pid INTEGER NOT NULL,
            process_name TEXT NOT NULL, stage TEXT NOT NULL,
            confidence REAL NOT NULL, matched_techniques TEXT NOT NULL,
            reasoning TEXT, recommended_action TEXT,
            raw_features_json TEXT, explained_features_json TEXT
        );
        CREATE TABLE IF NOT EXISTS agent_calls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL, detection_id INTEGER,
            agent_name TEXT NOT NULL, latency_ms INTEGER NOT NULL,
            tokens_in INTEGER, tokens_out INTEGER, cost_usd REAL
        );
        """


def init_db() -> None:
    """Create tables if they do not exist."""
    db_path = _get_db_path()
    with _lock:
        try:
            conn = sqlite3.connect(str(db_path), timeout=10)
            conn.executescript(_get_schema_sql())
            conn.commit()
            conn.close()
            logger.info(f"SPECTRA DB ready at {db_path}")
        except Exception as exc:
            logger.error(f"DB init failed: {exc}")


def _conn() -> sqlite3.Connection:
    """Open a connection to the DB, initialising if needed."""
    db_path = _get_db_path()
    if not db_path.exists():
        init_db()
    conn = sqlite3.connect(str(db_path), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


# ─────────────────────────────────────────────────────────────────────────────
# Write operations
# ─────────────────────────────────────────────────────────────────────────────

def save_detection(
    pid: int,
    process_name: str,
    stage: str,
    confidence: float,
    matched_techniques: List[str],
    reasoning: str = "",
    recommended_action: str = "",
    raw_features: Optional[Dict[str, Any]] = None,
    explained_features: Optional[List[Dict[str, Any]]] = None,
) -> int:
    """
    Persist a detection result to the database.

    Returns:
        The row ID of the newly inserted detection, or -1 on failure.
    """
    ts = datetime.now().isoformat()
    raw_json = json.dumps(raw_features or {})
    expl_json = json.dumps(explained_features or [])
    tech_json = json.dumps(matched_techniques or [])

    with _lock:
        try:
            conn = _conn()
            cur = conn.execute(
                """
                INSERT INTO detections
                  (timestamp, pid, process_name, stage, confidence,
                   matched_techniques, reasoning, recommended_action,
                   raw_features_json, explained_features_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, pid, process_name, stage, confidence, tech_json,
                 reasoning, recommended_action, raw_json, expl_json),
            )
            conn.commit()
            row_id = cur.lastrowid
            conn.close()
            logger.info(f"Saved detection id={row_id} pid={pid} stage={stage}")
            return row_id
        except Exception as exc:
            logger.error(f"Failed to save detection for PID {pid}: {exc}")
            return -1


def save_agent_call(
    detection_id: Optional[int],
    agent_name: str,
    latency_ms: int,
    tokens_in: int = 0,
    tokens_out: int = 0,
    cost_usd: float = 0.0,
) -> None:
    """Persist agent call telemetry for performance monitoring."""
    ts = datetime.now().isoformat()
    with _lock:
        try:
            conn = _conn()
            conn.execute(
                """
                INSERT INTO agent_calls
                  (timestamp, detection_id, agent_name, latency_ms, tokens_in, tokens_out, cost_usd)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, detection_id, agent_name, latency_ms, tokens_in, tokens_out, cost_usd),
            )
            conn.commit()
            conn.close()
        except Exception as exc:
            logger.error(f"Failed to save agent call telemetry: {exc}")


# ─────────────────────────────────────────────────────────────────────────────
# Read operations
# ─────────────────────────────────────────────────────────────────────────────

def get_detections(
    limit: int = 100,
    stage_filter: Optional[str] = None,
    pid_filter: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """
    Query recent detections from the database.

    Args:
        limit:        Maximum number of rows to return.
        stage_filter: If set, only return detections matching this stage.
        pid_filter:   If set, only return detections for this PID.

    Returns:
        List of detection dicts ordered by timestamp descending.
    """
    try:
        conn = _conn()
        query = "SELECT * FROM detections"
        params: List[Any] = []
        conditions: List[str] = []

        if stage_filter:
            conditions.append("stage = ?")
            params.append(stage_filter)
        if pid_filter is not None:
            conditions.append("pid = ?")
            params.append(pid_filter)

        if conditions:
            query += " WHERE " + " AND ".join(conditions)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        rows = conn.execute(query, params).fetchall()
        conn.close()

        results = []
        for row in rows:
            d = dict(row)
            # Parse JSON fields
            for field in ("matched_techniques", "raw_features_json", "explained_features_json"):
                try:
                    d[field] = json.loads(d.get(field) or "[]")
                except Exception:
                    d[field] = []
            results.append(d)

        return results
    except Exception as exc:
        logger.error(f"Failed to query detections: {exc}")
        return []


def get_detection_stats() -> Dict[str, Any]:
    """Return aggregate statistics for the detections table."""
    try:
        conn = _conn()
        total = conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
        by_stage_rows = conn.execute(
            "SELECT stage, COUNT(*) as cnt FROM detections GROUP BY stage"
        ).fetchall()
        by_stage = {row["stage"]: row["cnt"] for row in by_stage_rows}

        avg_conf_row = conn.execute(
            "SELECT AVG(confidence) FROM detections WHERE stage != 'benign'"
        ).fetchone()
        avg_confidence = round(float(avg_conf_row[0] or 0.0), 3)
        conn.close()

        return {
            "total_detections": total,
            "by_stage": by_stage,
            "avg_confidence": avg_confidence,
        }
    except Exception as exc:
        logger.error(f"Failed to get detection stats: {exc}")
        return {"total_detections": 0, "by_stage": {}, "avg_confidence": 0.0}


# Initialise on import
try:
    init_db()
except Exception as _init_exc:
    logger.warning(f"DB init on import skipped: {_init_exc}")
