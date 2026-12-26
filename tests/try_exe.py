"""Start spectra.exe or START.bat, check the window and server, and dump one harmless process.

    python tests/try_exe.py dist/spectra.exe window.png
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from conftest import FakeModel  # noqa: E402

URL = "http://127.0.0.1:5001"


def call(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(URL + path, data, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"{path} answered {exc.code}: {exc.read().decode(errors='replace')}")


def stream(path, body):
    request = urllib.request.Request(URL + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=600) as response:
        lines = response.read().decode("utf-8").splitlines()
    return [json.loads(line[6:]) for line in lines if line.startswith("data: {")]


def triage_with_a_stand_in_model(pid):
    """The whole triage as the page does it. The model is a stand-in, everything else is real."""
    model = FakeModel()
    call("/api/llm/config", {"provider": "local", "model": "stand-in", "base_url": model.url})
    case = {"case_id": stream("/api/forensics/analyze", {"pid": pid})[-1]["case_id"]}
    for event in stream("/api/forensics/run-plugins/stream", {**case, "all": True}):
        if event["type"] == "plugin-complete":
            record = event["record"]
            print(f"  {record['title']}: {record['source']}, {record['duration_s']} s, {record['summary']}")
            assert record["status"] == "ok" and not record["proxy"], record
    last = stream("/api/forensics/verdict", case)[-1]
    print(f"  Triage finished in {last['latency']['pipeline_s']} s")


def screenshot(path):
    script = ("Add-Type -AssemblyName System.Windows.Forms,System.Drawing; $b=[Windows.Forms.Screen]::PrimaryScreen.Bounds;"
              "$i=New-Object Drawing.Bitmap $b.Width,$b.Height; $g=[Drawing.Graphics]::FromImage($i);"
              f"$g.CopyFromScreen($b.Location,[Drawing.Point]::Empty,$b.Size); $i.Save('{path}')")
    subprocess.run(["powershell", "-NoProfile", "-Command", script], check=False)


def main() -> int:
    exe, picture = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    if exe.suffix == ".exe":
        plugins = subprocess.run([str(exe), "--vol", "-h"], capture_output=True, text=True, errors="replace", timeout=300).stdout
        assert "windows.pslist" in plugins, "spectra.exe --vol does not run Volatility"
        print("Volatility runs inside the exe")

    data = tempfile.mkdtemp()
    app = subprocess.Popen([str(exe)], stdin=subprocess.DEVNULL, env={**os.environ, "SPECTRA_DATA": data})
    target = subprocess.Popen(["powershell", "-NoProfile", "-Command", "Start-Sleep 300"])
    try:
        for _ in range(600):  # START.bat installs everything first
            assert app.poll() is None, f"{exe.name} ended with code {app.returncode}"
            try:
                call("/api/health")
                break
            except OSError:
                time.sleep(1)
        else:
            raise SystemExit("The server did not start")
        time.sleep(20)
        screenshot(picture)
        # The page itself starts the scan, so this also shows that the window has loaded.
        state = call("/api/scan/status")
        assert state["running"], "The window did not start the scan"
        print(f"The window started the scan, {state['metrics']['processes']} processes")
        dump = call("/api/memory/dump", {"pid": target.pid})
        assert Path(dump["path"]).stat().st_size == dump["size"] > 1_000_000
        print(f"Dumped a process with {dump['method']}, {dump['size'] // 2 ** 20} MB")
        triage_with_a_stand_in_model(target.pid)
        for _ in range(120):
            rows = [p for p in call("/api/scan/status")["processes"] if "\\" in p["path"] and p["status"] == "running"]
            unknown = [p for p in rows if p["digitalSignature"] == "Unknown"]
            if not unknown:
                break
            time.sleep(2)
        print(f"Signature column: {len(rows) - len(unknown)} of {len(rows)} filled")
        assert len(unknown) < len(rows) / 10, unknown
        own = [p["name"] for p in rows if p["isSpectra"]]
        print(f"SPECTRA's own processes, not scored: {own}")
        assert own and not call("/api/scan/stop", {})["running"]
    finally:
        target.kill()
        subprocess.run(["taskkill", "/PID", str(app.pid), "/T", "/F"], capture_output=True)
    print(f"{exe.name} works")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
