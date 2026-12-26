"""
Keeps one analysis together from the first click to the saved verdict.

A case holds the evidence, both agents' replies, the check results and the time
of every step. The saved file is complete enough to answer "what did the model
see, which model was it, and what did it say" without the app.
"""

import json
import re
import threading
import uuid
from collections import OrderedDict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

import psutil

from server.pipeline import evidence as evidence_module

SCHEMA = "spectra-verdict/1"
MAX_OPEN_CASES = 50


class Case:
    def __init__(self, evidence: Dict[str, Any]):
        self.id = uuid.uuid4().hex[:12]
        self.evidence = evidence
        self.agent1: Dict[str, Any] = {}
        self.agent2: Dict[str, Any] = {}
        self.settings: Any = None
        self.saved_to: Optional[Path] = None
        self.steps: Dict[str, float] = {}

    def latency(self) -> Dict[str, Any]:
        """Working time of the pipeline. Time spent waiting for the user is not in it."""
        return {"steps_s": {k: round(v, 3) for k, v in self.steps.items()},
                "pipeline_s": round(sum(self.steps.values()), 3),
                "definition": "pipeline_s is evidence + Agent 1 + checks + Agent 2. Clicks, the process dump and "
                              "the RAM capture are not included."}

    def record(self) -> Dict[str, Any]:
        return {"schema": SCHEMA, "case_id": self.id, "saved_at": evidence_module.now_iso(),
                "decision": self.agent2.get("decision"), "attack_stage": self.agent2.get("attack_stage"),
                "latency": self.latency(), "agent1": self.agent1, "agent2": self.agent2, "evidence": self.evidence}

    def save(self, folder: Path) -> Path:
        name = re.sub(r"[^A-Za-z0-9._-]+", "_", (self.evidence.get("process") or {}).get("name") or "unknown")[:40]
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"verdict_{name}_{datetime.now():%Y%m%d_%H%M%S}_{self.id}.json"
        path.write_text(json.dumps(self.record(), indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        return path


_cases: "OrderedDict[str, Case]" = OrderedDict()
_lock = threading.Lock()


def add(case: Case) -> Case:
    with _lock:
        _cases[case.id] = case
        while len(_cases) > MAX_OPEN_CASES:
            _cases.popitem(last=False)
    return case


def get(case_id: Any) -> Optional[Case]:
    with _lock:
        return _cases.get(str(case_id or ""))


def _same_process(stored: Dict[str, Any], live: Dict[str, Any]) -> bool:
    """False when Windows gave the PID to another program since it was listed."""
    return not stored.get("name") or stored["name"].lower() == live["name"].lower()


def build_evidence(pid: int, stored: Dict[str, Any], dump: Dict[str, Any],
                   image: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Evidence for a process picked in the app. Falls back to the stored record if it has exited."""
    try:
        process = evidence_module.process_metadata(pid)
        running = _same_process(stored, process)
    except psutil.Error:
        process, running = {}, False
    if not running:
        if not stored:
            raise LookupError(f"process {pid} is not running and was never recorded")
        process = {"pid": pid, "name": stored.get("name", ""), "path": stored.get("path", ""),
                   "command_line": stored.get("commandLine", ""), "ppid": stored.get("ppid", 0),
                   "parent_name": stored.get("parentName", ""), "owner": stored.get("owner", ""),
                   "cpu_percent": stored.get("cpuUsage", 0), "memory_mb": stored.get("memoryUsage", 0),
                   "create_time": stored.get("createTime"), "connections": stored.get("networkConnections") or [],
                   "modules": dump.get("loaded_modules") or []}
        try:
            process["create_time_epoch"] = datetime.fromisoformat(stored["createTime"]).timestamp()
        except (KeyError, TypeError, ValueError):
            process["create_time_epoch"] = None
    signature = evidence_module.signature(process.get("path", ""))
    problem = evidence_module.image_problem(image, process.get("create_time_epoch"))
    return {
        "schema": evidence_module.SCHEMA, "collected_at": evidence_module.now_iso(), "collected_by": "app",
        "process": process, "process_running": running, "signature": signature,
        "triage": evidence_module.triage_result(process, signature["status"]),
        "monitor": {"first_seen_at": stored.get("firstSeenAt"), "flagged_at": stored.get("flaggedAt")},
        "dump": {k: dump.get(v) for k, v in (("path", "dump_path"), ("size", "size"), ("sha256", "sha256"),
                                             ("method", "method"))} if dump else {},
        "memory_image": {**(image or {}), "usable": not problem, "problem": problem},
        "checks": {},
    }
