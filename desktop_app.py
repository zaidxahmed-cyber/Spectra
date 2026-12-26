import sys
import os
import threading
import time
import logging
import io
from pathlib import Path

if len(sys.argv) > 1 and sys.argv[1] == '--vol':
    # The app starts itself this way to run Volatility 3, so the exe needs no separate vol.exe.
    from volatility3.cli import main as volatility_main
    sys.argv = ['vol'] + sys.argv[2:]
    sys.exit(volatility_main())

# Force UTF-8 encoding for standard streams on Windows
if sys.platform == 'win32':
    try:
        if hasattr(sys.stdout, 'reconfigure'):
            sys.stdout.reconfigure(encoding='utf-8')
            sys.stderr.reconfigure(encoding='utf-8')
        else:
            sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
            sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')
    except Exception:
        pass


# Configure logging - write to file in frozen mode
log_file = None
if getattr(sys, 'frozen', False):
    log_dir = os.path.join(os.environ.get('USERPROFILE', '.'), 'SpectraAnalysis', 'logs')
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, 'spectra_app.log')

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stderr),
        logging.FileHandler(log_file, encoding='utf-8') if log_file else logging.NullHandler()
    ]
)
logger = logging.getLogger('Spectra-LAUNCHER')

# Resolve project root
PROJECT_ROOT = Path(__file__).parent
sys.path.insert(0, str(PROJECT_ROOT))

def start_flask_backend():
    """Start the Flask/SocketIO backend in a background thread."""
    try:
        from server.api_server import app, socketio, start_wmi_monitor
        from server.config import API_HOST, API_PORT
        logger.info(f"Starting Spectra backend on {API_HOST}:{API_PORT}")
        socketio.run(app, host=API_HOST, port=API_PORT, debug=False, allow_unsafe_werkzeug=True)
    except Exception as e:
        logger.error(f"Backend startup failed: {e}", exc_info=True)

def wait_for_backend(host: str, port: int, timeout: int = 15):
    """Wait until the Flask backend is responding."""
    import urllib.request
    url = f"http://127.0.0.1:{port}/api/health"
    start = time.time()
    while time.time() - start < timeout:
        try:
            urllib.request.urlopen(url, timeout=1)
            return True
        except Exception:
            time.sleep(0.2)
    return False


def cleanup_backend_session(port: int):
    try:
        import urllib.request
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/session/cleanup",
            method="POST",
        )
        urllib.request.urlopen(req, timeout=2)
    except Exception as exc:
        logger.debug(f"Session cleanup skipped: {exc}")


def start_backend_collection(port: int):
    try:
        import urllib.request
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/wmi-monitor/start",
            method="POST",
        )
        urllib.request.urlopen(req, timeout=2)
    except Exception as exc:
        logger.debug(f"Monitor start skipped: {exc}")

def main():
    try:
        import webview
    except ImportError:
        logger.error("pywebview is not installed.")
        sys.exit(1)

    # Enable High DPI support to fix blurriness
    try:
        import ctypes
        # SetProcessDPIAware is simpler and often more reliable on some Windows versions
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

    from server.config import API_PORT

    # Start backend in background thread
    backend_thread = threading.Thread(target=start_flask_backend, daemon=True)
    backend_thread.start()

    # Wait for backend
    logger.info("Waiting for Spectra engine to initialize...")
    backend_ready = wait_for_backend("127.0.0.1", API_PORT)
    if not backend_ready:
        logger.error("Spectra backend did not become ready. Aborting desktop window launch.")
        sys.exit(1)
    cleanup_backend_session(API_PORT)
    start_backend_collection(API_PORT)

    # Load from Flask server (Port 5000) instead of Vite (8080)
    url = f"http://127.0.0.1:{API_PORT}"
    logger.info(f"Loading platform UI: {url}")

    # Logo path for window icon
    from server.config import get_resource_path
    logo_path = get_resource_path(os.path.join("public", "spectra-logo.png"))
    
    # Check if logo exists
    if not os.path.exists(logo_path):
        logger.warning(f"Logo not found at {logo_path}, using default")
        logo_path = None

    # Create native window with Spectra branding
    window = webview.create_window(
        title="Spectra - Fileless Malware Detection",
        url=url,
        width=1400,
        height=900,
        min_size=(1024, 700),
        resizable=True,
        text_select=True,
        background_color='#0a0a0a',  # Spectra dark background
        frameless=False,  # Keep window frame for better UX
    )

    logger.info("Spectra is ready.")

    # Use a lambda to maximize once the loop starts to avoid race conditions
    webview.start(lambda w: w.maximize(), window, debug=False)
    cleanup_backend_session(API_PORT)
    logger.info("Spectra closed.")
    logger.info("Spectra desktop closed.")

if __name__ == "__main__":
    main()
