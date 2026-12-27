import csv
import json
import sys

import pytest
import spectra_eval

from server.pipeline import stats


def write_manifest(folder, **change):
    row = {**dict.fromkeys(spectra_eval.MANIFEST_COLUMNS, ""), "sample_id": "B01", "label": "benign", "category": "admin script",
           "launch_command": f'"{sys.executable}" -c "import time; time.sleep(8)"', **change}
    path = folder / "manifest.csv"
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, spectra_eval.MANIFEST_COLUMNS)
        writer.writeheader()
        writer.writerow(row)
    return path


def collect(tmp_path, *extra, **change):
    return spectra_eval.main(["collect", "--manifest", str(write_manifest(tmp_path, **change)), "--sample", "B01",
                              "--out", str(tmp_path / "runs"), "--network", "none", "--observe", "1", "--no-dump", *extra])


def test_collect_judge_report(tmp_path, model):
    assert collect(tmp_path) == 0
    folder = tmp_path / "runs" / "B01_run1"
    saved = json.loads((folder / "evidence.json").read_text())
    assert saved["outcome"] == "collected" and len(saved["checks"]) == 6 and saved["process_tree"]
    judge = ["judge", "--runs", str(tmp_path / "runs"), "--provider", "local", "--model", "m", "--base-url", model.url, "--repeats", "3"]
    assert spectra_eval.main(judge) == 0
    calls = len(model.requests)
    assert calls == 3 * 1 + 3 * 2
    assert spectra_eval.main(judge) == 0 and len(model.requests) == calls  # finished work is not repeated
    assert spectra_eval.main(["report", "--runs", str(tmp_path / "runs")]) == 0
    text = (tmp_path / "runs" / "report.md").read_text()
    assert "| Benign | 0 | 3 | 0 | 0 | 0 |" in text  # raw labels: three times SUSPICIOUS
    assert "| Full system | 0 | 0 | 1 | 0 | 0 |" in text and "| Full system | 0 | 0 | 0 | 1 | 0 |" in text  # lenient, strict
    assert "fake-model-2026-01-01" in text and "What makes it fileless" in text
    with pytest.raises(SystemExit, match="already has evidence"):
        collect(tmp_path)
    (folder / "evidence.json").write_text(json.dumps({**saved, "edited": True}))
    with pytest.raises(SystemExit, match="changed after"):
        spectra_eval.main(["report", "--runs", str(tmp_path / "runs")])


def test_failed_calls_are_not_saved(tmp_path, model):
    collect(tmp_path)
    model.fail_times = 99
    assert spectra_eval.main(["judge", "--runs", str(tmp_path / "runs"), "--provider", "local", "--model", "m",
                              "--base-url", model.url, "--repeats", "1"]) == 1
    assert not list(tmp_path.glob("runs/*/verdicts/**/*.json"))


def test_sample_that_exits_is_counted(tmp_path):
    assert collect(tmp_path, launch_command="true") == 0
    assert spectra_eval.main(["report", "--runs", str(tmp_path / "runs")]) == 0
    text = (tmp_path / "runs" / "report.md").read_text()
    assert "Nothing could be examined in: B01_run1" in text
    assert "| Triage flag | 0 | 0 | 1 | 0 | 1 |" in text


@pytest.mark.parametrize("change, message", [
    ({"label": "malicious"}, "isolated VM"),
    ({"launch_command": "/samples/malware/x"}, "malware"),
    ({"launch_command": "run B01.exe"}, "b01"),
    ({"launch_command": ""}, "launch_command"),
    ({"file_path": "/nope"}, "does not exist"),
    ({"file_path": __file__, "sha256": "00"}, "does not match"),
    ({"label": "maybe"}, "label must be"),
])
def test_collect_refuses(tmp_path, change, message):
    with pytest.raises(SystemExit, match=message):
        collect(tmp_path, **change)
    assert not (tmp_path / "runs").exists()


def test_statistics():
    assert [round(v, 3) for v in stats.wilson(19, 20)] == [0.764, 0.991]
    assert [round(v, 3) for v in stats.wilson(1, 12)] == [0.015, 0.354]
    assert stats.mcnemar_exact(5, 1) == pytest.approx(0.21875)
    assert stats.majority(["a", "b"], "tie") == "tie"
    assert stats.confusion([("Malicious", "NO_VERDICT"), ("Benign", "NO_VERDICT")]) == {"TP": 0, "FN": 1, "FP": 1, "TN": 0, "no_verdict": 2}


def test_proposed_benign_rows_are_usable():
    rows = spectra_eval.read_manifest(spectra_eval.ROOT / "eval" / "benign_candidates.csv")
    assert len(rows) == 38 and all(r["launch_command"] and not spectra_eval.giveaways(r) for r in rows.values())


def test_code_version_of_a_downloaded_folder(monkeypatch, tmp_path):
    """Without git, VERSION.json says which commit the folder is, and a changed file is noticed."""
    from server.pipeline import evidence
    monkeypatch.setattr(evidence, "__file__", str(tmp_path / "server" / "pipeline" / "evidence.py"))
    (tmp_path / "server" / "pipeline").mkdir(parents=True)
    source = tmp_path / "server" / "pipeline" / "evidence.py"
    source.write_text("a")
    assert evidence.code_version()["commit"] == "unknown"
    (tmp_path / "VERSION.json").write_text(json.dumps({"commit": "abc", "files": {"server/pipeline/evidence.py": evidence.sha256_file(str(source))}}))
    assert evidence.code_version() == {"commit": "abc", "uncommitted_changes": False}
    source.write_text("b")
    assert evidence.code_version()["uncommitted_changes"] is True
