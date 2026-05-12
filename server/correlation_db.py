"""
SPECTRA Forensic Correlation Database
=====================================
Persistent store for processes, dumps, plugin results, verdicts, and IOCs so that
future sessions can correlate against historical observations.

Default backend: SQLite (zero-config, ships with the exe).
Optional MySQL: set env SPECTRA_MYSQL_URL=mysql+pymysql://user:pw@host/db to enable.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

DEFAULT_DB_DIR = Path(os.getcwd()) / "SpectraAnalysis" / "db"
DEFAULT_DB_PATH = DEFAULT_DB_DIR / "spectra_correlation.db"


SCHEMA = """
CREATE TABLE IF NOT EXISTS processes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    name            TEXT NOT NULL,
    name_lc         TEXT NOT NULL,
    exe_path        TEXT,
    cmdline_hash    TEXT,
    exe_sha256      TEXT,
    parent_name     TEXT,
    times_observed  INTEGER DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_processes_name_lc ON processes(name_lc);
CREATE INDEX IF NOT EXISTS idx_processes_exe_sha ON processes(exe_sha256);
CREATE INDEX IF NOT EXISTS idx_processes_cmdline_hash ON processes(cmdline_hash);

CREATE TABLE IF NOT EXISTS dumps (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    process_id      INTEGER REFERENCES processes(id),
    pid             INTEGER NOT NULL,
    dump_path       TEXT NOT NULL,
    dump_sha256     TEXT,
    size_bytes      INTEGER,
    captured_at     TEXT NOT NULL,
    method          TEXT
);
CREATE INDEX IF NOT EXISTS idx_dumps_process ON dumps(process_id);
CREATE INDEX IF NOT EXISTS idx_dumps_sha ON dumps(dump_sha256);

CREATE TABLE IF NOT EXISTS plugin_results (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    dump_id         INTEGER REFERENCES dumps(id),
    plugin          TEXT NOT NULL,
    status          TEXT NOT NULL,
    output_json     TEXT,
    executed_at     TEXT NOT NULL,
    duration_ms     INTEGER
);
CREATE INDEX IF NOT EXISTS idx_plugin_results_dump ON plugin_results(dump_id);
CREATE INDEX IF NOT EXISTS idx_plugin_results_plugin ON plugin_results(plugin);

CREATE TABLE IF NOT EXISTS verdicts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    process_id          INTEGER REFERENCES processes(id),
    dump_id             INTEGER REFERENCES dumps(id),
    verdict             TEXT NOT NULL,         -- benign | suspicious | malicious | fileless
    confidence          REAL NOT NULL,
    analysis_method     TEXT,                  -- metadata_only | volatility | hybrid
    plugins_used        TEXT,                  -- JSON array
    features            TEXT,                  -- JSON object
    reasoning           TEXT,
    matched_techniques  TEXT,                  -- JSON array
    created_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_verdicts_process ON verdicts(process_id);
CREATE INDEX IF NOT EXISTS idx_verdicts_verdict ON verdicts(verdict);

CREATE TABLE IF NOT EXISTS iocs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    kind            TEXT NOT NULL,             -- ip | domain | url | sha256 | string | regkey
    value           TEXT NOT NULL,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    occurrences     INTEGER DEFAULT 1,
    UNIQUE(kind, value)
);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);

CREATE TABLE IF NOT EXISTS ioc_links (
    ioc_id          INTEGER REFERENCES iocs(id),
    verdict_id      INTEGER REFERENCES verdicts(id),
    PRIMARY KEY (ioc_id, verdict_id)
);
"""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


class CorrelationDB:
    """Thread-safe correlation database. SQLite-backed by default."""

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = Path(db_path or DEFAULT_DB_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._initialise()

    def _initialise(self):
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self):
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    # ── Processes ───────────────────────────────────────────────
    def upsert_process(
        self,
        name: str,
        exe_path: str = "",
        cmdline: str = "",
        parent_name: str = "",
        exe_sha256: str = "",
    ) -> int:
        now = datetime.utcnow().isoformat()
        name_lc = (name or "").lower()
        cmdline_hash = _sha256_text(cmdline or "") if cmdline else ""
        with self._lock:
            cur = self._conn.execute(
                "SELECT id, times_observed FROM processes WHERE name_lc=? AND IFNULL(exe_path,'')=? LIMIT 1",
                (name_lc, exe_path or ""),
            )
            row = cur.fetchone()
            if row:
                pid_id = row["id"]
                self._conn.execute(
                    "UPDATE processes SET last_seen=?, times_observed=?, cmdline_hash=COALESCE(NULLIF(?,''),cmdline_hash), exe_sha256=COALESCE(NULLIF(?,''),exe_sha256), parent_name=COALESCE(NULLIF(?,''),parent_name) WHERE id=?",
                    (now, row["times_observed"] + 1, cmdline_hash, exe_sha256, parent_name, pid_id),
                )
            else:
                cur = self._conn.execute(
                    "INSERT INTO processes (first_seen,last_seen,name,name_lc,exe_path,cmdline_hash,exe_sha256,parent_name,times_observed) VALUES (?,?,?,?,?,?,?,?,1)",
                    (now, now, name, name_lc, exe_path or "", cmdline_hash, exe_sha256, parent_name),
                )
                pid_id = cur.lastrowid
            self._conn.commit()
            return int(pid_id)

    def lookup_process_history(self, name: str, exe_path: str = "", cmdline: str = "") -> Dict[str, Any]:
        """Return prior observations for the same process identity."""
        name_lc = (name or "").lower()
        cmdline_hash = _sha256_text(cmdline or "") if cmdline else ""
        with self._lock:
            cur = self._conn.execute(
                "SELECT id, first_seen, last_seen, times_observed FROM processes WHERE name_lc=? ORDER BY times_observed DESC LIMIT 1",
                (name_lc,),
            )
            row = cur.fetchone()
            history = dict(row) if row else {}
            verdicts: List[Dict[str, Any]] = []
            if row:
                vcur = self._conn.execute(
                    "SELECT verdict, confidence, analysis_method, reasoning, created_at FROM verdicts WHERE process_id=? ORDER BY id DESC LIMIT 10",
                    (row["id"],),
                )
                verdicts = [dict(r) for r in vcur.fetchall()]
            cmdline_match = None
            if cmdline_hash:
                ccur = self._conn.execute(
                    "SELECT COUNT(*) AS n FROM processes WHERE cmdline_hash=?",
                    (cmdline_hash,),
                )
                cr = ccur.fetchone()
                cmdline_match = int(cr["n"]) if cr else 0
            return {
                "process": history,
                "recent_verdicts": verdicts,
                "cmdline_hash_seen_count": cmdline_match,
            }

    # ── Dumps ───────────────────────────────────────────────────
    def record_dump(self, process_id: int, pid: int, dump_path: str, size_bytes: int, dump_sha256: str = "", method: str = "procdump") -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO dumps (process_id,pid,dump_path,dump_sha256,size_bytes,captured_at,method) VALUES (?,?,?,?,?,?,?)",
                (process_id, pid, dump_path, dump_sha256, size_bytes, datetime.utcnow().isoformat(), method),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    # ── Plugin results ──────────────────────────────────────────
    def record_plugin_result(self, dump_id: int, plugin: str, status: str, output: Any, duration_ms: int = 0) -> int:
        try:
            output_json = json.dumps(output, default=str)
        except Exception:
            output_json = json.dumps({"raw": str(output)})
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO plugin_results (dump_id,plugin,status,output_json,executed_at,duration_ms) VALUES (?,?,?,?,?,?)",
                (dump_id, plugin, status, output_json, datetime.utcnow().isoformat(), duration_ms),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    # ── Verdicts ────────────────────────────────────────────────
    def record_verdict(
        self,
        process_id: int,
        dump_id: Optional[int],
        verdict: str,
        confidence: float,
        analysis_method: str,
        plugins_used: List[str],
        features: Dict[str, Any],
        reasoning: str,
        matched_techniques: List[str],
    ) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO verdicts (process_id,dump_id,verdict,confidence,analysis_method,plugins_used,features,reasoning,matched_techniques,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    process_id,
                    dump_id,
                    verdict,
                    float(confidence),
                    analysis_method,
                    json.dumps(plugins_used or []),
                    json.dumps(features or {}, default=str),
                    reasoning or "",
                    json.dumps(matched_techniques or []),
                    datetime.utcnow().isoformat(),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    # ── IOCs ────────────────────────────────────────────────────
    def upsert_ioc(self, kind: str, value: str) -> int:
        now = datetime.utcnow().isoformat()
        with self._lock:
            cur = self._conn.execute(
                "SELECT id, occurrences FROM iocs WHERE kind=? AND value=?",
                (kind, value),
            )
            row = cur.fetchone()
            if row:
                self._conn.execute(
                    "UPDATE iocs SET last_seen=?, occurrences=? WHERE id=?",
                    (now, row["occurrences"] + 1, row["id"]),
                )
                self._conn.commit()
                return int(row["id"])
            cur = self._conn.execute(
                "INSERT INTO iocs (kind,value,first_seen,last_seen,occurrences) VALUES (?,?,?,?,1)",
                (kind, value, now, now),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def link_ioc_to_verdict(self, ioc_id: int, verdict_id: int):
        with self._lock:
            try:
                self._conn.execute(
                    "INSERT OR IGNORE INTO ioc_links (ioc_id,verdict_id) VALUES (?,?)",
                    (ioc_id, verdict_id),
                )
                self._conn.commit()
            except Exception:
                pass

    def lookup_ioc(self, value: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT id,kind,value,first_seen,last_seen,occurrences FROM iocs WHERE value=? LIMIT 1",
                (value,),
            )
            row = cur.fetchone()
            return dict(row) if row else None

    # ── Stats ───────────────────────────────────────────────────
    def stats(self) -> Dict[str, int]:
        with self._lock:
            out = {}
            for table in ("processes", "dumps", "plugin_results", "verdicts", "iocs"):
                try:
                    cur = self._conn.execute(f"SELECT COUNT(*) AS n FROM {table}")
                    row = cur.fetchone()
                    out[table] = int(row["n"]) if row else 0
                except Exception:
                    out[table] = 0
            return out


# ─────────────────────────────────────────────────────────────────────────────
# Singleton helper
# ─────────────────────────────────────────────────────────────────────────────

_DB_SINGLETON: Optional[CorrelationDB] = None
_DB_LOCK = threading.Lock()


def get_correlation_db() -> CorrelationDB:
    global _DB_SINGLETON
    with _DB_LOCK:
        if _DB_SINGLETON is None:
            _DB_SINGLETON = CorrelationDB()
        return _DB_SINGLETON
