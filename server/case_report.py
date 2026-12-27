"""Writes one case as a single HTML page that opens in any browser and prints to PDF."""

import html
from pathlib import Path
from typing import Any, Dict, List

_STYLE = """body{font:14px/1.5 "Segoe UI",Arial,sans-serif;color:#1b2430;max-width:980px;margin:32px auto;padding:0 20px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #cfd6df;padding-bottom:4px}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #cfd6df;padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#f1f4f8}.key td:first-child{width:200px;font-weight:600}.verdict{border:2px solid;border-radius:6px;padding:12px 16px;margin:16px 0}
.MALICIOUS{border-color:#b42318}.SUSPICIOUS{border-color:#b54708}.BENIGN{border-color:#067647}.INCONCLUSIVE,.NO_VERDICT{border-color:#667085}
.verdict b{font-size:19px}.note{color:#5b6675;font-size:13px}@media print{body{margin:0}}"""


def _text(value: Any) -> str:
    if value in (None, "", [], {}):
        return "n/a"
    if isinstance(value, list):
        value = ", ".join(str(v) for v in value)
    return html.escape(str(value))


def _table(header: List[str], rows: List[List[Any]], empty: str) -> str:
    if not rows:
        return f"<p>{empty}</p>"
    head = "".join(f"<th>{_text(h)}</th>" for h in header)
    body = "".join("<tr>" + "".join(f"<td>{_text(c)}</td>" for c in row) + "</tr>" for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def _pairs(rows: List[List[Any]]) -> str:
    return '<table class="key">' + "".join(f"<tr><td>{_text(a)}</td><td>{_text(b)}</td></tr>" for a, b in rows) + "</table>"


def _list(items: Any) -> str:
    items = items if isinstance(items, list) else []
    return "<ul>" + "".join(f"<li>{_text(i)}</li>" for i in items) + "</ul>" if items else "<p>None given.</p>"


def _rows(items: Any, *names: str) -> List[List[Any]]:
    return [[item.get(n) for n in names] for item in items if isinstance(item, dict)] if isinstance(items, list) else []


def _risk(value: Any) -> str:
    return "not given" if value is None else f"{value} / 100"


def _source(check: Dict[str, Any]) -> str:
    if check.get("status") != "ok":
        return "no result"
    if check.get("source") == "memory_image":
        return "RAM image"
    if check.get("source") == "process_dump":
        return "memory of the process (dump)"
    return "running system, stand-in only" if check.get("proxy") else "running system"


def _finding(finding: Dict[str, Any]) -> str:
    shown = {k: v for k, v in finding.items() if k not in ("pid", "name", "severity") and v not in (None, "")}
    return f"[{finding['severity']}] " * bool(finding.get("severity")) + "; ".join(f"{k}: {v}" for k, v in shown.items())


def render(record: Dict[str, Any]) -> str:
    evidence, agent1, agent2 = record["evidence"], record["agent1"], record["agent2"]
    process, verdict, first = evidence["process"], agent2.get("verdict") or {}, agent1.get("report") or {}
    decision, llm, dump, image = record["decision"], agent2["llm"], evidence.get("dump") or {}, evidence["memory_image"]
    label = decision["raw_label"]
    checks = [[c.get("title"), _source(c), c.get("summary") or c.get("error"),
               "\n".join(_finding(f) for f in (c.get("findings") or [])[:10])] for c in evidence["checks"].values()]
    parts = [
        f'<div class="verdict {html.escape(label)}"><b>{_text(label.replace("_", " "))}</b><br>'
        f'Confidence: {_text(verdict.get("confidence"))}. Risk score: {_risk(agent2.get("risk_score"))}. '
        f'Attack stage: {_text(record["attack_stage"]["stage"])}.<p>{_text(agent2.get("error") or verdict.get("verdict_summary"))}</p></div>',
        '<p class="note">A language model gave this verdict. The risk score and confidence are its own estimates, not measured '
        'probabilities. Check the evidence below before you act on it.</p>',
        "<h2>Process</h2>", _pairs([
            ["Name and PID", f'{process.get("name")} ({process.get("pid")})'], ["Path", process.get("path")],
            ["Command line", process.get("command_line")],
            ["Parent", f'{process.get("parent_name") or "unknown"} ({process.get("ppid")})'], ["Owner", process.get("owner")],
            ["Started", process.get("create_time")], ["Signature", " ".join(filter(None, evidence["signature"].values()))],
            ["CPU and memory", f'{process.get("cpu_percent")} %, {process.get("memory_mb")} MB'],
            ["Connections", [c.get("remote") for c in process.get("connections") or [] if c.get("remote")]],
            ["Triage score", f'{evidence["triage"]["score"]} / 100, {evidence["triage"]["band"].replace("_", " ")}'],
            ["Process dump", dump.get("path")], ["Dump SHA-256", dump.get("sha256")],
            ["RAM image", image.get("path") if image.get("usable") else f'not used, {image.get("problem")}']]),
        "<h2>Analyst narrative</h2>", f'<p>{_text(verdict.get("analyst_narrative"))}</p>',
        "<h2>Decision factors</h2>", _table(["Factor", "Detail", "Basis", "Check", "Severity"], _rows(
            verdict.get("decision_factors"), "factor", "detail", "evidence_type", "supporting_check", "severity"), "None given."),
        "<h2>Indicators</h2>", _table(["Type", "Indicator", "Description", "Check", "Severity", "Basis"], _rows(
            verdict.get("iocs"), "type", "indicator", "description", "supporting_check", "severity", "evidence_basis"), "None given."),
        "<h2>MITRE ATT&amp;CK</h2>", _table(["Technique", "Name", "Tactic", "Evidence", "Confidence"], _rows(
            verdict.get("mitre_mapping"), "technique_id", "technique_name", "tactic", "evidence", "confidence"), "No technique was mapped."),
        "<h2>Checks</h2>", _table(["Check", "Read from", "Result", "Findings, first 10"], checks, "No check ran."),
        "<h2>First agent</h2>", _pairs([
            ["First impression", first.get("preliminary_assessment")], ["Risk score", _risk(agent1.get("risk_score"))],
            ["Summary", first.get("case_summary")], ["Checks it chose", agent1.get("checks_selected") or "none, so all six ran"],
            ["Memory checks added to its choice", agent1.get("checks_always_run") or "none needed"]]),
        "<h2>Recommended next steps</h2>", _list(verdict.get("recommended_next_steps")),
        "<h2>What could not be checked</h2>", _list(verdict.get("data_gaps")),
        "<h2>How this verdict was made</h2>", _pairs([
            ["Model", f'{llm.get("model_returned") or llm.get("model_requested")} ({llm.get("provider")})'],
            ["Pipeline time", f'{record["latency"]["pipeline_s"]} s'],
            ["Steps", [f"{k} {v} s" for k, v in record["latency"]["steps_s"].items()]],
            ["Values hidden from the model", sum((agent2.get("redacted") or {}).values())],
            ["Instruction-like text in the evidence", "yes, check this verdict by hand" if agent2.get("instruction_like_text") else "none found"],
            ["Prompt SHA-256", agent2.get("prompt_sha256")]]),
    ]
    title = f'SPECTRA report: {_text(process.get("name"))}'
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{title}</title><style>{_STYLE}</style></head><body>'
            f'<h1>{title}</h1><p class="note">Case {_text(record["case_id"])}, {_text(record["saved_at"])}. '
            f'This file is not redacted. It can hold user names and secrets from command lines.</p>{"".join(parts)}</body></html>')


def write(record: Dict[str, Any], path: Path) -> Path:
    path.write_text(render(record), encoding="utf-8")
    return path
