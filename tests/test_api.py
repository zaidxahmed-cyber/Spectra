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
    with api_server.app.test_client() as test_client:
        test_client.post("/api/llm/config", json={"provider": "local", "model": "m", "base_url": model.url})
        yield test_client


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
    assert [e["plugin"] for e in done] == ["spectra_execpath", "spectra_parentchild"]
    assert all(e["source"] == "live_host" for e in done)
    last = events(client.post("/api/forensics/verdict", json=case))[-1]
    assert last["decision"]["raw_label"] == "SUSPICIOUS"
    saved = json.loads(Path(last["saved_to"]).read_text(encoding="utf-8"))
    assert set(saved["latency"]["steps_s"]) == {"evidence", "agent1", "checks", "agent2"}
    assert saved["agent2"]["llm"]["model_returned"] == "fake-model-2026-01-01"
    assert saved["evidence"]["checks"] and saved["agent1"]["checks_requested"]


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


def test_stage_lookup(client):
    assert client.post("/api/mitre/stage", json={"techniques": ["T1055"]}).get_json()["stage"]
    assert client.post("/api/mitre/stage", json={}).status_code == 400


def test_exe_entry_point_runs_volatility():
    done = subprocess.run([sys.executable, str(ROOT / "desktop_app.py"), "--vol", "-p", str(ROOT / "custom plugins"), "-h"],
                          capture_output=True, text=True, timeout=60)
    assert "spectra_hollowing.SpectraHollowing" in done.stdout
