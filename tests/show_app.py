"""
Use the real SPECTRA window on Windows the way a person does, and record the screen.

    python tests/show_app.py <local model> <folder>

Three harmless targets: Notepad, PowerShell, and a paused Character Map with a second program written into its memory.
Needs Ollama with the model, and: pip install playwright imageio-ffmpeg
"""
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import imageio_ffmpeg
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from altered_process import PING, RX, Paused  # noqa: E402
from server import launch  # noqa: E402  altered_process puts the project on the path

URL = "http://127.0.0.1:5001"
# The app itself, only with the debugging port of its window open so that this script can click in it.
START = "import sys, webview; webview.settings['REMOTE_DEBUGGING_PORT'] = 9222; sys.path.insert(0, '.'); import desktop_app; desktop_app.main()"


def answers(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            return json.loads(response.read())
    except (OSError, ValueError):
        return None


def wait_for(check, seconds, what):
    end = time.time() + seconds
    while time.time() < end:
        found = check()
        if found:
            return found
        time.sleep(1)
    raise SystemExit(f"Waited {seconds} s for {what}")


class Show:
    def __init__(self, page, out, started):
        self.page, self.out, self.started, self.marks = page, out, started, []

    def mark(self, text):
        self.marks.append({"t": round(time.time() - self.started, 1), "text": text})
        print(self.marks[-1], flush=True)

    def picture(self, name):
        self.page.wait_for_timeout(700)
        self.page.screenshot(path=self.out / f"{name}.png")

    def go(self, route):
        self.page.evaluate(f"location.hash = '#/{route}'")
        self.page.wait_for_timeout(1500)

    def dump(self, name, pid):
        self.mark(f"dump {name}")
        self.go("dump")
        box = self.page.get_by_placeholder("Type process name")
        box.fill(str(pid))
        self.page.get_by_text(f"PID {pid}", exact=True).first.click()
        self.page.wait_for_timeout(800)
        self.page.get_by_role("button", name="Take Dump").click()
        self.page.wait_for_timeout(700)
        self.page.get_by_role("button", name="Take Dump").wait_for(timeout=120000)
        self.page.wait_for_timeout(1500)
        self.picture(f"{name}_1_dump")

    def triage(self, name, pid):
        page = self.page
        self.mark(f"agent1 {name}")
        self.go("forensics")
        page.get_by_label("Target process").select_option(str(pid))
        page.wait_for_timeout(1200)
        page.get_by_role("button", name="Run Forensic Triage").click()
        page.get_by_text("Open Verdict Agent").wait_for(timeout=900000)
        self.mark(f"checks {name}")
        page.wait_for_timeout(3000)
        self.picture(f"{name}_2_checks")
        page.get_by_text("Assessment Report").click()
        page.wait_for_timeout(2500)
        self.picture(f"{name}_3_agent1")
        self.mark(f"agent2 {name}")
        page.get_by_text("Open Verdict Agent").click()
        page.get_by_text("How this verdict was made").wait_for(timeout=900000)
        self.mark(f"verdict {name}")
        page.wait_for_timeout(4000)
        self.picture(f"{name}_4_verdict")


def walk(show, model, targets):
    page = show.page
    show.mark("dashboard")
    page.wait_for_timeout(4000)
    show.go("dashboard")
    show.picture("0_dashboard")
    wait_for(lambda: sum(p["digitalSignature"] == "Unknown" for p in answers(URL + "/api/scan/status")["processes"] if "\\" in p["path"]) < 5,
             240, "the signatures")
    show.mark("monitor")
    show.go("scan")
    page.wait_for_timeout(2500)
    show.picture("0_monitor")
    show.mark("model")
    show.go("forensics")
    page.get_by_label("Model provider").select_option("local")
    page.get_by_label("Model name").fill(model)
    page.get_by_role("button", name="Save model").click()
    page.wait_for_timeout(1500)
    for name, pid in targets.items():
        show.dump(name, pid)
        show.triage(name, pid)
    show.mark("end")


def main() -> int:
    model, out = sys.argv[1], Path(sys.argv[2]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    notepad = launch.start([r"C:\Windows\System32\notepad.exe"])["pid"]
    shell = launch.start([r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"])["pid"]
    app = film = None
    with Paused([r"C:\Windows\System32\charmap.exe"]) as altered:
        altered.allocate(Path(PING).read_bytes(), RX)
        try:
            app = subprocess.Popen([sys.executable, "-c", START], cwd=ROOT, env={**os.environ, "SPECTRA_DATA": str(out / "data")})
            wait_for(lambda: answers("http://127.0.0.1:9222/json/version"), 90, "the SPECTRA window")
            film = subprocess.Popen([imageio_ffmpeg.get_ffmpeg_exe(), "-y", "-loglevel", "error", "-f", "gdigrab", "-framerate", "5", "-i", "desktop",
                                     "-c:v", "libx264", "-crf", "30", "-preset", "veryfast", "-pix_fmt", "yuv420p",
                                     "-vf", "crop=trunc(iw/2)*2:trunc(ih/2)*2", str(out / "screen.mkv")], stdin=subprocess.PIPE)
            started = time.time()
            with sync_playwright() as play:
                browser = play.chromium.connect_over_cdp("http://127.0.0.1:9222")
                page = browser.contexts[0].pages[0]
                page.wait_for_url(URL + "/**", timeout=30000)
                show = Show(page, out, started)
                try:
                    walk(show, model, {"notepad": notepad, "powershell": shell, "altered_charmap": altered.pid})
                except Exception:
                    show.picture("problem")
                    raise
                finally:
                    (out / "marks.json").write_text(json.dumps(show.marks), encoding="utf-8")
        finally:
            if film:
                film.communicate(b"q", timeout=60)
            for pid in (notepad, shell, *([app.pid] if app else [])):
                subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
