-- SPECTRA Detection Database Schema
-- Based on the Argus research paper (Singh & Tripathy, Computers & Security, 2025)

CREATE TABLE IF NOT EXISTS detections (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp               TEXT NOT NULL,
    pid                     INTEGER NOT NULL,
    process_name            TEXT NOT NULL,
    stage                   TEXT NOT NULL,
    confidence              REAL NOT NULL,
    matched_techniques      TEXT NOT NULL,   -- JSON array of technique IDs
    reasoning               TEXT,
    recommended_action      TEXT,
    raw_features_json       TEXT,            -- JSON from extract_volatility_features
    explained_features_json TEXT             -- JSON from Agent 1 output
);

CREATE INDEX IF NOT EXISTS idx_detections_timestamp ON detections(timestamp);
CREATE INDEX IF NOT EXISTS idx_detections_stage      ON detections(stage);
CREATE INDEX IF NOT EXISTS idx_detections_pid        ON detections(pid);

CREATE TABLE IF NOT EXISTS agent_calls (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp     TEXT NOT NULL,
    detection_id  INTEGER REFERENCES detections(id),
    agent_name    TEXT NOT NULL,             -- "explainer" or "classifier"
    latency_ms    INTEGER NOT NULL,
    tokens_in     INTEGER,
    tokens_out    INTEGER,
    cost_usd      REAL
);

CREATE INDEX IF NOT EXISTS idx_agent_calls_detection ON agent_calls(detection_id);
CREATE INDEX IF NOT EXISTS idx_agent_calls_timestamp ON agent_calls(timestamp);
