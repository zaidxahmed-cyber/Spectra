import pytest
import spectra_rules as rules

from server.pipeline import baselines, triage
from server.pipeline.labels import NO_VERDICT, describe


@pytest.mark.parametrize("text, raw, lenient, strict", [
    ("MALICIOUS", "MALICIOUS", "Malicious", "Malicious"),
    ("Suspicious", "SUSPICIOUS", "Malicious", "Benign"),
    ("inconclusive", "INCONCLUSIVE", "Malicious", "Benign"),
    ("not malicious", "BENIGN", "Benign", "Benign"),
    ("MALICIOUS or BENIGN", NO_VERDICT, NO_VERDICT, NO_VERDICT),
    (None, NO_VERDICT, NO_VERDICT, NO_VERDICT),
])
def test_labels(text, raw, lenient, strict):
    found = describe(text)
    assert (found["raw_label"], found["lenient"], found["strict"]) == (raw, lenient, strict)


@pytest.mark.parametrize("child, parent, severity", [
    ("svchost.exe", "services.exe", None), ("svchost.exe", "explorer.exe", "HIGH"), ("svchost.exe", None, "MEDIUM"),
    ("explorer.exe", None, None), ("powershell.exe", "WINWORD.EXE", "HIGH"), ("notepad.exe", "cmd.exe", None),
])
def test_parent(child, parent, severity):
    found = rules.assess_parent(child, parent)
    assert (found and found["severity"]) == severity


@pytest.mark.parametrize("name, path, severity", [
    ("svchost.exe", r"C:\Windows\System32\svchost.exe", None),
    ("svchost.exe", r"\Device\HarddiskVolume3\Windows\System32\svchost.exe", None),
    ("svchost.exe", r"C:\Windows\Temp\svchost.exe", "HIGH"),
    ("tool.exe", r"C:\Users\a\AppData\Local\Temp\tool.exe", "MEDIUM"),
    ("code.exe", r"C:\Program Files\Code\code.exe", None),
])
def test_path(name, path, severity):
    found = rules.assess_path(name, path)
    assert (found and found["severity"]) == severity


def test_command_line():
    assert rules.assess_cmdline("powershell.exe", "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0A")
    assert not rules.assess_cmdline("powershell.exe", "powershell -ExecutionPolicy Bypass -File C:\\it\\inventory.ps1")
    assert not rules.assess_cmdline("notepad.exe", "notepad downloadstring.txt")


def test_autorun():
    onedrive = "C:\\Users\\a\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe"
    assert rules.assess_autorun(f'"{onedrive}" /background', "OneDrive.exe", onedrive)["severity"] == "MEDIUM"
    assert rules.assess_autorun("C:\\other.exe", "OneDrive.exe", onedrive)["severity"] == "LOW"
    assert rules.assess_autorun("powershell -enc SQBFAFgAIAAoAE4AZQB3AC0A")["severity"] == "HIGH"
    firefox, pwsh = "C:\\Program Files\\Mozilla Firefox\\firefox.exe", "C:\\Program Files\\PowerShell\\7\\pwsh.exe"
    assert rules.assess_autorun(f'"{firefox}" -os-autostart', "firefox.exe", firefox)["severity"] == "LOW"
    assert rules.assess_autorun(f'"{pwsh}" -File a.ps1', "pwsh.exe", pwsh)["severity"] == "MEDIUM"
    assert rules.assess_autorun(f'"{pwsh}" -enc SQBFAFgAIAAoAE4AZQB3AC0A', "pwsh.exe", pwsh)["severity"] == "HIGH"


def test_hollowing():
    ok = dict(peb_base=0x400000, section_base=0x400000, base_has_vad=True, protection="PAGE_EXECUTE_WRITECOPY")
    assert rules.assess_image_mapping("a.exe", mapped_file="\\x\\a.exe", **ok) == []
    assert rules.assess_image_mapping("a.exe", mapped_file="\\x\\b.exe", **ok)[0]["severity"] == "HIGH"
    assert rules.assess_image_mapping("a.exe", mapped_file=None, **ok)[0]["severity"] == "HIGH"
    # The kernel cuts process names to 15 characters.
    assert rules.assess_image_mapping("averyverylongna", mapped_file="\\x\\averyverylongname.exe", **ok) == []


def test_connections_count_only_where_they_are_unusual():
    severity = lambda *a: rules.assess_connection(*a)["severity"]  # noqa: E731
    assert severity("8.8.8.8", "ESTABLISHED", "chrome.exe", 443) == "LOW"
    assert severity("8.8.8.8", "ESTABLISHED", "PowerShell.exe", 443) == "MEDIUM"
    assert severity("8.8.8.8", "ESTABLISHED", "chrome.exe", 4444) == "MEDIUM"
    assert severity("10.0.0.1", "ESTABLISHED", "powershell.exe", 443) == "LOW"


def test_external_address():
    assert rules.is_external_ip("8.8.8.8") and rules.is_external_ip("::ffff:8.8.8.8")
    assert not any(rules.is_external_ip(ip) for ip in ("10.0.0.1", "127.0.0.1", "::1", "0.0.0.0", "", "bad"))


def test_triage_points():
    path = "C:\\Windows\\System32\\notepad.exe"
    assert triage.score("notepad.exe", path, 0, 0, [])["score"] == 0
    assert triage.score("notepad.exe", path, 51, 0, [{"remote": "1.2.3.4:443"}])["score"] == 65
    assert triage.score("notepad.exe", path, 0, 0, [{"remote": "[::1]:80"}])["score"] == 0
    assert triage.band(100, path, "Signed") == "unknown"
    assert triage.band(100, "C:\\Users\\a\\x.exe", "Unsigned") == "potentially_malicious"


def test_baselines(evidence):
    run = {name: f(evidence)["prediction"] for name, f in baselines.RULE_CONFIGS.items()}
    assert run == {"trivial": "Benign", "triage": "Malicious", "rules": "Benign", "rules_features": "Benign", "checks_only": "Benign"}
    evidence["checks"]["spectra_codeinjection"]["findings"] = [{"severity": "HIGH", "reason": "PAGE_EXECUTE_READWRITE"}]
    assert baselines.checks_only(evidence)["prediction"] == "Malicious"
    assert baselines.rules_features(evidence)["prediction"] == "Malicious"
    evidence["checks"]["spectra_codeinjection"]["source"] = "live_host"
    assert baselines.rules_features(evidence)["memory_features"] == "not measured"


def test_unmeasured_features_are_not_clean(evidence):
    evidence["dump"] = {"error": "ProcDump failed"}
    evidence["signature"] = {"status": "Unknown"}
    evidence["checks"] = {}
    for name in ("trivial", "rules", "rules_features", "checks_only"):
        assert baselines.RULE_CONFIGS[name](evidence)["prediction"] == NO_VERDICT


SYSTEM32 = "C:\\Windows\\System32\\"
TWELVE = [{"remote": f"8.8.8.{n}:443"} for n in range(12)]


@pytest.mark.parametrize("name, path, cpu, connections, signature, bands", [
    # TC-001: a signed system process at rest
    ("svchost.exe", SYSTEM32 + "svchost.exe", 0, [], "Signed", ("benign",)),
    # TC-002: odd name, high CPU, 12 connections
    ("a8f3k2x9.exe", "C:\\Users\\a\\Downloads\\a8f3k2x9.exe", 85, TWELVE, "Unsigned", ("suspicious", "potentially_malicious")),
    # TC-003: a signed vendor process must not be escalated, even when it is busy
    ("RtkAudUService64.exe", SYSTEM32 + "DriverStore\\RtkAudUService64.exe", 0, [], "Signed", ("benign", "unknown")),
    ("RtkAudUService64.exe", SYSTEM32 + "DriverStore\\RtkAudUService64.exe", 90, TWELVE, "Signed", ("benign", "unknown")),
])
def test_report_cases(name, path, cpu, connections, signature, bands):
    points = triage.score(name, path, cpu, 0, connections)["score"]
    assert triage.band(points, path, signature) in bands
