"""Starts the SPECTRA server and opens its window."""

import logging
import socket
import sys
import threading
import time
from pathlib import Path

if len(sys.argv) > 1 and sys.argv[1] == "--vol":
    # The app starts itself this way to run Volatility 3, so the exe needs no separate vol.exe.
    from volatility3.cli import main as volatility_main
    sys.argv = ["vol"] + sys.argv[2:]
    sys.exit(volatility_main())
if len(sys.argv) > 1 and sys.argv[1] == "--ram":
    # Started with administrator rights to copy the RAM. The last argument is a file for its messages.
    from server import pmem
    with open(sys.argv[4], "w", encoding="utf-8") as said:
        sys.stdout = sys.stderr = said
        sys.exit(pmem.main(sys.argv[2:4]))

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, str(Path(__file__).resolve().parent))

from server import config  # noqa: E402

LOG_FILE = config.ANALYSIS_DIR / "logs" / "spectra.log"
LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s",
                    handlers=[logging.StreamHandler(sys.stderr), logging.FileHandler(LOG_FILE, encoding="utf-8")])
logger = logging.getLogger("spectra")


def port_open() -> bool:
    with socket.socket() as probe:
        probe.settimeout(0.5)
        return probe.connect_ex(("127.0.0.1", config.API_PORT)) == 0


def main() -> int:
    try:
        import webview
    except ImportError:
        logger.error("pywebview is not installed. Run: pip install -r requirements.txt")
        return 1
    if port_open():
        logger.error("Port %s is in use. Close the other SPECTRA window, or set API_PORT in .env.", config.API_PORT)
        return 1

    from server import api_server
    threading.Thread(target=api_server.run, daemon=True).start()
    deadline = time.time() + 20
    while not port_open():
        if time.time() > deadline:
            logger.error("The SPECTRA server did not start. See %s", LOG_FILE)
            return 1
        time.sleep(0.2)

    if sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.SetProcessDPIAware()  # keeps the text sharp on scaled displays
    window = webview.create_window("SPECTRA", f"http://127.0.0.1:{config.API_PORT}", width=1400, height=900,
                                   min_size=(1024, 700), text_select=True, background_color="#0a0a0a")
    webview.start(lambda: window.maximize())
    api_server.monitor.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
