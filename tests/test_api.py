import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def client(model):
    from server import api_server
    api_server.monitor.clear()
    api_server.session.dumps.clear()
    with api_server.app.test_client() as test_client:
        test_client.post("/api/llm/config", json={"provider": "local", "model": "m", "base_url": model.url})
        yield test_client
    api_server.monitor.clear()


def events(response):
    assert response.status_code == 200, response.get_data(as_text=True)
    lines = response.get_data(as_text=True).splitlines()
    return [json.loads(line[6:]) for line in lines if line.startswith("data: ") and line != "data: [DONE]"]


def test_whole_flow(client, model):
    first = events(client.post("/api/forensics/analyze", json={"pid": os.getpid()}))[-1]
    assert first["type"] == "result" and first["memory_image"]["usable"] is False
    case = {"case_id": first["case_id"]}
    assert client.post("/api/forensics/verdict", json=case).status_code == 409
    ran = events(client.post("/api/forensics/run-plugins/stream", json=case))
    done = [e for e in ran if e["type"] == "plugin-complete"]
    # No memory image, so the malfind that Agent 1 asked for is not available.
    assert [e["plugin"] for e in done] == ["spectra_execpath", "spectra_parentchild", "spectra_codeinjection", "spectra_hollowing"]
    # Only Windows can dump the process, so elsewhere the two memory checks fall back to the running system.
    memory = "process_dump" if sys.platform == "win32" else "live_host"
    assert [e["record"]["source"] for e in done] == ["live_host", "live_host", memory, memory]
    last = events(client.post("/api/forensics/verdict", json=case))[-1]
    assert last["decision"]["raw_label"] == "SUSPICIOUS"
    assert last["risk_score"] == 55 and first["agent1"]["risk_score"] == 40
    saved = json.loads(Path(last["saved_to"]).read_text(encoding="utf-8"))
    assert set(saved["latency"]["steps_s"]) == {"dump", "evidence", "agent1", "checks", "agent2"}
    assert saved["agent2"]["llm"]["model_returned"] == "fake-model-2026-01-01"
    assert saved["evidence"]["checks"] and saved["agent1"]["checks_requested"]


def test_all_six_checks_on_request(client, model):
    """Agent 1's picks run first. The case says which checks were added."""
    case = {"case_id": events(client.post("/api/forensics/analyze", json={"pid": os.getpid()}))[-1]["case_id"]}
    ran = [e["plugin"] for e in events(client.post("/api/forensics/run-plugins/stream", json={**case, "all": True})) if e["type"] == "plugin-complete"]
    assert ran[:4] == ["spectra_execpath", "spectra_parentchild", "spectra_codeinjection", "spectra_hollowing"] and len(set(ran)) == len(ran) == 6
    saved = json.loads(Path(events(client.post("/api/forensics/verdict", json=case))[-1]["saved_to"]).read_text(encoding="utf-8"))
    assert saved["agent1"]["checks_added_by_user"] == ran[4:]


def test_verdict_comes_from_the_model(client, model):
    """main once returned fixed verdicts by process name. The same process must follow the model."""
    for label in ("BENIGN", "MALICIOUS"):
        model.agent2 = json.dumps({"verdict": label})
        case = {"case_id": events(client.post("/api/forensics/analyze", json={"pid": os.getpid()}))[-1]["case_id"]}
        events(client.post("/api/forensics/run-plugins/stream", json=case))
        assert events(client.post("/api/forensics/verdict", json=case))[-1]["decision"]["raw_label"] == label


def test_errors(client, model):
    assert client.post("/api/forensics/analyze", json={}).status_code == 400
    assert client.post("/api/forensics/analyze", json={"pid": 99999999}).status_code == 404
    assert client.post("/api/forensics/verdict", json={"case_id": "x"}).status_code == 404
    model.fail_times = 9
    assert events(client.post("/api/forensics/analyze", json={"pid": os.getpid()}))[-1]["type"] == "error"


def test_model_settings(client):
    local = client.get("/api/llm/config").get_json()
    assert local["ready"] and not local["sends_data_off_host"]
    cloud = client.post("/api/llm/config", json={"provider": "openai", "model": ""}).get_json()
    assert cloud["sends_data_off_host"] and "apiKey" not in cloud
    assert client.post("/api/llm/config", json={"provider": "nope"}).status_code == 400


def test_other_websites_are_not_allowed(client):
    reply = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "Access-Control-Allow-Origin" not in reply.headers


def run_case(client):
    case = {"case_id": events(client.post("/api/forensics/analyze", json={"pid": os.getpid()}))[-1]["case_id"]}
    events(client.post("/api/forensics/run-plugins/stream", json=case))
    events(client.post("/api/forensics/verdict", json=case))
    return case


def test_report_export(client, model):
    """FR-2.6. Text from the model and the machine must not become HTML."""
    model.agent2 = json.dumps({"verdict": "SUSPICIOUS", "verdict_summary": "<script>alert(1)</script>", "risk_score": 55,
                               "decision_factors": "not a list", "recommended_next_steps": ["look at it"]})
    path = Path(client.post("/api/forensics/report", json=run_case(client)).get_json()["path"])
    page = path.read_text(encoding="utf-8")
    assert "SUSPICIOUS" in page and "55 / 100" in page and "look at it" in page and "T1055" not in page
    assert "<script" not in page and "&lt;script&gt;" in page
    assert client.post("/api/forensics/report", json={"case_id": "x"}).status_code == 404


def test_scan_start_stop(client):
    """FR-1.5, FR-1.6 and TC-006 through the API."""
    assert not client.get("/api/scan/status").get_json()["running"]
    started = client.post("/api/scan/start").get_json()
    assert started["running"] and started["metrics"]["processes"] == len(started["processes"]) > 0
    stopped = client.post("/api/scan/stop").get_json()
    assert not stopped["running"] and stopped["processes"]
    assert client.post("/api/reset").get_json()["processes"] == []


def test_dump_counts_and_reaches_agent1(client, model, monkeypatch):
    """FR-1.4, FR-2.1 and TC-007. The dump itself needs Windows, so it is replaced here."""
    from server import acquisition
    monkeypatch.setattr(acquisition, "dump_process", lambda pid, path: {"path": str(path), "size": 7, "sha256": "ab" * 32, "method": "ProcDump"})
    assert client.post("/api/memory/dump", json={"pid": os.getpid()}).status_code == 404
    client.post("/api/scan/start")
    assert client.post("/api/memory/dump", json={"pid": os.getpid()}).get_json()["sha256"] == "ab" * 32
    assert client.get("/api/scan/status").get_json()["metrics"]["dumps"] == 1
    events(client.post("/api/forensics/analyze", json={"pid": os.getpid()}))
    sent = json.loads(model.requests[-1]["messages"][1]["content"])["evidence"]
    assert sent["process"]["pid"] == os.getpid() and sent["process"]["path"] and sent["triage"]["band"]
    assert "full dump" in sent["process_dump"]


def test_failed_dump_says_why(client):
    client.post("/api/scan/start")
    if os.name != "nt":
        reply = client.post("/api/memory/dump", json={"pid": os.getpid()})
        assert reply.status_code == 500 and "Windows" in reply.get_json()["error"]
        assert "Windows" in client.post("/api/memory/acquire-ram").get_json()["error"]


def test_auto_dump_once_per_name_and_not_after_stop(client, monkeypatch):
    from server import api_server
    taken = []
    monkeypatch.setattr(api_server, "take_dump", lambda record, source: taken.append(record["pid"]))
    monkeypatch.setattr(api_server.dump_pool, "submit", lambda step, record: step(record))
    rows = [{"pid": pid, "name": "odd.exe", "status": "running", "classification": band}
            for pid, band in ((1, "unknown"), (2, "suspicious"), (3, "suspicious"))]
    client.post("/api/scan/start")
    api_server.consider_auto_dump(rows)
    assert taken == []
    api_server.session.auto_dump = True
    api_server.consider_auto_dump(rows)
    assert taken == [2]
    client.post("/api/scan/stop")
    api_server.auto_dump(rows[2])
    assert taken == [2]


def test_missing_key_says_what_to_do(client):
    reply = client.post("/api/llm/config", json={"provider": "anthropic", "model": ""}).get_json()
    assert not reply["ready"] and "ANTHROPIC_API_KEY" in reply["problem"]
    assert "ANTHROPIC_API_KEY" in client.post("/api/forensics/analyze", json={"pid": os.getpid()}).get_json()["error"]


def test_exe_entry_point_runs_volatility():
    done = subprocess.run([sys.executable, str(ROOT / "desktop_app.py"), "--vol", "-p", str(ROOT / "custom plugins"), "-h"],
                          capture_output=True, text=True, timeout=60)
    assert "spectra_hollowing.SpectraHollowing" in done.stdout
