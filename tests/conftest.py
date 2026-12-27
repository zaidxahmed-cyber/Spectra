import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "custom plugins"), str(ROOT / "tools")]

AGENT1_REPLY = {"case_summary": "test", "preliminary_assessment": "SUSPICIOUS", "risk_score": 40,
                "recommended_plugins": ["spectra_execpath", "spectra_parentchild", "windows.malfind", "made_up"]}
AGENT2_REPLY = {"verdict": "SUSPICIOUS", "confidence": "LOW", "risk_score": 55, "verdict_summary": "test verdict",
                "mitre_mapping": [{"technique_id": "T1055"}]}


class FakeModel:
    """An OpenAI-compatible server on localhost. It records every request."""

    def __init__(self):
        self.requests, self.reject, self.fail_times = [], {}, 0
        self.agent1, self.agent2 = json.dumps(AGENT1_REPLY), json.dumps(AGENT2_REPLY)
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def send(self, code, body, kind="application/json"):
                self.send_response(code)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append(request)
                for option, message in fake.reject.items():
                    if option in request:
                        return self.send(400, json.dumps({"error": {"message": message}}).encode())
                if fake.fail_times:
                    fake.fail_times -= 1
                    return self.send(500, b'{"error": {"message": "try again"}}')
                text = fake.agent1 if "first of two agents" in request["messages"][0]["content"] else fake.agent2
                base = {"id": "r1", "object": "chat.completion.chunk", "created": 1, "model": "fake-model-2026-01-01"}
                parts = [text[i:i + 40] for i in range(0, len(text), 40)]
                chunks = [{**base, "choices": [{"index": 0, "delta": {"content": part}, "finish_reason": None}]} for part in parts]
                chunks.append({**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
                chunks.append({**base, "choices": [], "usage": {"prompt_tokens": 1000, "completion_tokens": 100, "total_tokens": 1100}})
                self.send(200, "".join(f"data: {json.dumps(c)}\n\n" for c in chunks).encode() + b"data: [DONE]\n\n", "text/event-stream")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/v1"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def model(monkeypatch, tmp_path):
    from server import config
    from server.agents import client
    monkeypatch.setattr(config, "ANALYSIS_DIR", tmp_path / "analysis")
    monkeypatch.setattr(config, "RESULTS_DIR", tmp_path / "results")
    monkeypatch.setattr(config, "DUMPS_DIR", tmp_path / "dumps")
    monkeypatch.setattr(config, "PROCESSES_DIR", tmp_path)
    monkeypatch.setattr(client, "RETRY_WAIT_S", (0, 0))
    for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "SPECTRA_LLM_PROVIDER", "SPECTRA_LLM_MODEL", "SPECTRA_LLM_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    fake = FakeModel()
    yield fake
    fake.server.shutdown()


@pytest.fixture
def evidence():
    def check(name, severity=None, source="memory_image"):
        findings = [{"severity": severity, "reason": f"{name} {severity}"}] if severity else []
        return {"check": name, "title": name, "status": "ok", "source": source, "proxy": False, "findings": findings,
                "summary": "", "error": "", "duration_s": 0.1}
    names = ("parentchild", "execpath", "regmonitor", "codeinjection", "hollowing", "netactivity")
    return {
        "sample": {"sample_id": "M01", "label": "malicious", "category": "TellTaleFamily", "notes": "TellTaleNote"},
        "process": {"pid": 42, "name": "powershell.exe", "owner": "PC\\zed",
                    "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "command_line": "powershell -password hunter2 C:\\Users\\zed\\a.ps1", "connections": []},
        "signature": {"status": "Signed", "signer": "Microsoft"},
        "triage": {"score": 35, "flagged": True, "band": "unknown", "criteria": {"unusual_name": False, "unusual_network_activity": True}},
        "dump": {"path": "C:\\TellTaleFolder\\process.dmp", "size": 10, "sha256": "ab" * 32, "features": {"yara_rules_hit": []}},
        "memory_image": {"usable": True, "path": "memory.raw", "problem": ""},
        "checks": {f"spectra_{n}": check(f"spectra_{n}") for n in names},
    }
