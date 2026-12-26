"""
The web server behind the SPECTRA window: REST calls, server-sent events for the
two agents, and Socket.IO for live updates.

It has no login, so it listens on 127.0.0.1 only and refuses other websites.
"""

import json
import logging
import os
import re
import secrets
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

import psutil
from flask import Flask, Response, jsonify, request, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO
from werkzeug.exceptions import HTTPException

from server import acquisition, case_report, config, keystore
from server.agents.client import (LOCAL_BASE_URL, PROVIDERS, LLMError, LLMResult, LLMSettings, load_saved_settings,
                                  resolve_settings, save_settings, stream)
from server.monitor import ProcessMonitor, now
from server.pipeline import cases, checks, judge

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

app = Flask(__name__, static_folder=None)
app.config["SECRET_KEY"] = secrets.token_hex(32)
CORS(app, resources={r"/api/*": {"origins": config.CORS_ORIGINS}})
# Plain threads: dumps, Volatility and model calls block, and must not hold up the rest of the app.
socketio = SocketIO(app, cors_allowed_origins=config.CORS_ORIGINS, async_mode="threading")

FRONTEND_DIR = checks.app_root() / "dist" / "spa"


class ApiError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


@app.errorhandler(ApiError)
def api_error(error: ApiError):
    return jsonify({"error": str(error)}), error.status


@app.errorhandler(Exception)
def unexpected_error(error: Exception):
    if isinstance(error, HTTPException):
        return jsonify({"error": error.description}), error.code
    logger.exception("request failed")
    return jsonify({"error": f"{type(error).__name__}: {error}"}), 500


def body() -> Dict[str, Any]:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def pid_from(data: Dict[str, Any]) -> int:
    try:
        pid = int(data.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    if pid <= 0:
        raise ApiError("pid is required")
    return pid


# ── state ────────────────────────────────────────────────────────────────────

class Session:
    """What the window shows. Files on disk are never deleted by a reset."""

    def __init__(self):
        self.lock = threading.RLock()
        self.dumps: List[Dict[str, Any]] = []
        self.log: deque = deque(maxlen=100)
        self.auto_dump = False
        self.auto_dumped: Set[str] = set()
        self.capturing = False


session = Session()
dump_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="dump")


def emit_log(message: str, level: str = "info") -> None:
    entry = {"timestamp": now(), "message": message, "level": level}
    session.log.appendleft(entry)
    socketio.emit("activity_log", entry)
    logger.info(message)


def metrics() -> Dict[str, int]:
    processes = monitor.processes()
    return {"processes": sum(p["status"] == "running" for p in processes),
            "flagged": sum(p["suspicionScore"] > 0 for p in processes), "dumps": len(session.dumps)}


def on_new_process(record: Dict[str, Any]) -> None:
    socketio.emit("process_detected", record)
    consider_auto_dump([record])


def on_refresh(records: List[Dict[str, Any]]) -> None:
    socketio.emit("processes", {"processes": records, "metrics": metrics()})
    consider_auto_dump(records)


monitor = ProcessMonitor(on_new_process, on_refresh)


# ── frontend ─────────────────────────────────────────────────────────────────

@app.route("/", defaults={"path": "index.html"})
@app.route("/<path:path>")
def frontend(path: str):
    if path.startswith("api/"):
        raise ApiError("There is no such API call.", 404)
    if not (FRONTEND_DIR / "index.html").exists():
        return "The user interface is not built. Run: npm install, then npm run build", 503
    return send_from_directory(FRONTEND_DIR, path if (FRONTEND_DIR / path).is_file() else "index.html")


@app.route("/api/health")
def health():
    return jsonify({"status": "healthy", "timestamp": now()})


# ── process monitor ──────────────────────────────────────────────────────────

def scan_state() -> Dict[str, Any]:
    return {"running": monitor.running, "auto_dump": session.auto_dump, "processes": monitor.processes(),
            "dumps": list(session.dumps), "metrics": metrics()}


@app.route("/api/scan/status")
def scan_status():
    return jsonify(scan_state())


@app.route("/api/scan/start", methods=["POST"])
def scan_start():
    if not monitor.running:
        monitor.start()
        emit_log(f"Scan started, {metrics()['processes']} processes are running")
    return jsonify(scan_state())


@app.route("/api/scan/stop", methods=["POST"])
def scan_stop():
    """Nothing is collected after this call returns, until the user starts the scan again."""
    if monitor.running:
        monitor.stop()
        saved = save_process_list()
        emit_log(f"Scan stopped. Process list saved to {saved}")
    return jsonify(scan_state())


@app.route("/api/scan/auto-dump", methods=["POST"])
def scan_auto_dump():
    """Turn on or off: dump each process that reaches the band "suspicious", once per program name."""
    session.auto_dump = bool(body().get("enabled"))
    if session.auto_dump and monitor.running:
        consider_auto_dump(monitor.processes())
    return jsonify(scan_state())


@app.route("/api/reset", methods=["POST"])
def reset():
    """Forget the lists of the last window. Dumps, images and results stay on disk."""
    monitor.clear()
    with session.lock:
        session.dumps.clear()
        session.auto_dumped.clear()
        session.auto_dump = False
    return jsonify(scan_state())


def save_process_list() -> Path:
    path = config.PROCESSES_DIR / f"processes_{datetime.now():%Y%m%d_%H%M%S}.json"
    processes = monitor.processes()
    path.write_text(json.dumps({"captured_at": now(), "count": len(processes), "processes": processes}, indent=2), encoding="utf-8")
    return path


@app.route("/api/activity-log")
def activity_log():
    return jsonify({"log": list(session.log)})


# ── process dumps ────────────────────────────────────────────────────────────

def take_dump(process: Dict[str, Any], source: str) -> Dict[str, Any]:
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", process["name"])[:60] or "process"
    path = config.DUMPS_DIR / f"{name}_{process['pid']}_{datetime.now():%Y%m%d_%H%M%S}.dmp"
    dump = {**acquisition.dump_process(process["pid"], path), "pid": process["pid"], "name": process["name"],
            "process_created": process.get("createTime"), "timestamp": now(), "source": source}
    with session.lock:
        session.dumps.insert(0, dump)
    socketio.emit("dump_created", dump)
    socketio.emit("metrics", metrics())
    emit_log(f"Dumped {process['name']} ({process['pid']}) with {dump['method']}")
    return dump


@app.route("/api/memory/dump", methods=["POST"])
def memory_dump():
    pid = pid_from(body())
    process = monitor.get(pid)
    if not process:
        raise ApiError(f"Process {pid} is not in the process list. Start the scan first.", 404)
    if process["status"] == "exited":
        raise ApiError(f"{process['name']} ({pid}) has already ended, so its memory is gone.", 409)
    try:
        return jsonify(take_dump(process, "manual"))
    except acquisition.AcquisitionError as exc:
        raise ApiError(str(exc), 500)


def consider_auto_dump(records: List[Dict[str, Any]]) -> None:
    if not session.auto_dump:
        return
    for record in records:
        if record["status"] == "exited" or record["classification"] not in ("suspicious", "potentially_malicious"):
            continue
        with session.lock:
            if record["name"].lower() in session.auto_dumped:
                continue
            session.auto_dumped.add(record["name"].lower())
        dump_pool.submit(auto_dump, record)


def auto_dump(record: Dict[str, Any]) -> None:
    # The scan can have been stopped while this waited in the queue.
    if not (monitor.running and session.auto_dump):
        return
    try:
        take_dump(record, "automatic")
    except Exception as exc:
        emit_log(f"Automatic dump of {record['name']} failed. {exc}", "warning")


# ── RAM image ────────────────────────────────────────────────────────────────

RAM_IMAGE = config.MEMORY_IMAGES_DIR / "memory.raw"


def _image_info_path(image: Path) -> Path:
    return image.with_name(image.name + ".json")


def current_memory_image() -> Optional[Dict[str, Any]]:
    """The newest RAM image with the time its capture started, or None. Process dumps are not RAM images."""
    images = [p for kind in ("*.raw", "*.mem", "*.vmem", "*.img") for p in config.MEMORY_IMAGES_DIR.glob(kind)]
    if not images or session.capturing:
        return None
    path = max(images, key=lambda p: p.stat().st_mtime)
    try:
        info = json.loads(_image_info_path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        info = {}
    return {**info, "path": str(path), "size": path.stat().st_size}


@app.route("/api/memory/image")
def memory_image():
    tool = acquisition.ram_tool()
    return jsonify({"tool": acquisition.tool_label(tool) if tool else "", "capturing": session.capturing,
                    "image": current_memory_image()})


@app.route("/api/memory/acquire-ram", methods=["POST"])
def acquire_ram():
    try:
        acquisition.check_ram_capture(RAM_IMAGE.parent)
    except acquisition.AcquisitionError as exc:
        raise ApiError(str(exc), 409)
    with session.lock:
        if session.capturing:
            raise ApiError("A RAM capture is already running.", 409)
        session.capturing = True
    threading.Thread(target=run_ram_capture, daemon=True).start()
    return jsonify({"status": "capturing", "path": str(RAM_IMAGE)}), 202


def run_ram_capture() -> None:
    emit_log("RAM capture started")
    try:
        _image_info_path(RAM_IMAGE).unlink(missing_ok=True)
        info = acquisition.capture_ram(RAM_IMAGE, lambda size: socketio.emit("ram_progress", {"written": size}))
        _image_info_path(RAM_IMAGE).write_text(json.dumps(info, indent=2), encoding="utf-8")
        # The first Volatility run downloads the Windows symbols. Doing it now keeps the checks inside their time limit.
        socketio.emit("ram_progress", {"written": info["size"], "preparing": True})
        prepared = checks.run_volatility("windows.info.Info", str(RAM_IMAGE), None, timeout=600)
        if prepared["error"]:
            emit_log(f"Volatility cannot read the image yet: {prepared['error'][-300:]}", "warning")
        emit_log(f"RAM image saved: {RAM_IMAGE} ({info['size'] / 1024 ** 3:.1f} GB)")
        session.capturing = False
        socketio.emit("ram_complete", {"image": current_memory_image()})
    except Exception as exc:
        session.capturing = False
        emit_log(f"RAM capture failed. {exc}", "error")
        socketio.emit("ram_failed", {"error": str(exc)})


# ── the two agents ───────────────────────────────────────────────────────────

def _sse(payload: Dict[str, Any]) -> str:
    return f"data: {json.dumps(payload, default=str)}\n\n"


def event_stream(events: Iterator[Dict[str, Any]]) -> Response:
    """Send a generator as server-sent events. An exception becomes an error event."""
    def guarded():
        try:
            for event in events:
                yield _sse(event)
        except Exception as exc:
            logger.error("pipeline step failed: %s", exc)
            yield _sse({"type": "error", "error": str(exc)})
        yield "data: [DONE]\n\n"

    return Response(guarded(), mimetype="text/event-stream", headers={"Cache-Control": "no-cache"})


def llm_settings() -> LLMSettings:
    """The chosen provider with its key. Without a choice, the provider whose key exists, OpenAI first."""
    keys = {name: keystore.load(name) for name in keystore.ENV_NAMES}
    provider = os.getenv("SPECTRA_LLM_PROVIDER", "") or load_saved_settings().get("provider", "")
    if not provider:
        provider = "anthropic" if keys["anthropic"] and not keys["openai"] else "openai"
    if provider in keys and not keys[provider]:
        raise LLMError(f"There is no {provider} API key. Enter it under Language Model on the DFIR page, "
                       f"or put {keystore.ENV_NAMES[provider]} in the .env file.")
    return resolve_settings(keys.get(provider, ""), provider=provider)


def open_case() -> cases.Case:
    case = cases.get(body().get("case_id"))
    if not case:
        raise ApiError("This case is not open any more. Run the DFIR agent again.", 404)
    return case


def dump_for_triage(pid: int, stored: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
    """The dump of this process, and whether it was taken now. Without one the memory checks have nothing to read."""
    process = stored
    if not stored:
        try:
            running = psutil.Process(pid)
            process = {"pid": pid, "name": running.name(), "status": "running",
                       "createTime": datetime.fromtimestamp(running.create_time()).isoformat()}
        except psutil.Error as exc:
            return {"error": f"the process could not be opened: {exc}"}, False
    for dump in session.dumps:
        if dump["pid"] == pid and dump["process_created"] == process.get("createTime") and Path(dump["path"]).exists():
            return dump, False
    if process["status"] == "exited":
        return {"error": "the process ended before it was dumped"}, False
    try:
        return take_dump(process, "triage"), True
    except acquisition.AcquisitionError as exc:
        emit_log(str(exc), "warning")
        return {"error": str(exc)}, True


@app.route("/api/forensics/analyze", methods=["POST"])
def forensics_analyze():
    """Open a case for a process and stream Agent 1's assessment."""
    pid = pid_from(body())
    try:
        settings = llm_settings()
    except LLMError as exc:
        raise ApiError(str(exc))
    stored = monitor.get(pid) or {}
    if not stored and not psutil.pid_exists(pid):
        raise ApiError(f"process {pid} is not running and was never recorded", 404)

    def events():
        yield {"type": "status", "text": "Reading the memory of the process"}
        clock = time.perf_counter()
        dump, taken = dump_for_triage(pid, stored)
        dumped = time.perf_counter()
        yield {"type": "status", "text": "Collecting evidence"}
        case = cases.Case(cases.build_evidence(pid, stored, dump, current_memory_image()))
        case.settings = settings
        case.steps.update({"dump": dumped - clock} if taken else {}, evidence=time.perf_counter() - dumped)
        cases.add(case)
        yield {"type": "status", "text": "Agent 1 is thinking"}
        system, user, meta = judge.agent1_prompt(case.evidence)
        for item in stream(settings, system, user, judge.AGENT1_MAX_TOKENS, json_mode=True):
            if isinstance(item, LLMResult):
                case.agent1 = {**judge.read_agent1(item, case.evidence), **meta}
                case.steps["agent1"] = item.latency_s
            else:
                yield {"content": item}
        yield {"type": "result", "case_id": case.id, "agent1": case.agent1,
               "memory_image": case.evidence["memory_image"], "dump": case.evidence["dump"], "triage": case.evidence["triage"]}

    return event_stream(events())


@app.route("/api/forensics/run-plugins/stream", methods=["POST"])
def forensics_run_plugins():
    """
    Run the checks that Agent 1 chose for a case, one event per check.

    With "all" the other SPECTRA checks run after them. The saved case says which ones were added that way.
    """
    case = open_case()
    if not case.agent1:
        raise ApiError("Agent 1 has not finished for this case.", 409)

    chosen = case.agent1["checks_to_run"]
    added = [name for name in checks.SPECTRA_CHECKS if name not in chosen] if body().get("all") else []
    case.agent1["checks_added_by_user"] = added

    def events():
        evidence, image, dump = case.evidence, case.evidence["memory_image"], case.evidence["dump"]
        started = time.perf_counter()
        evidence["checks"] = {}
        for name in chosen + added:
            yield {"type": "plugin-start", "plugin": name}
            record = checks.run_check(name, evidence["process"]["pid"], image["path"] if image["usable"] else "",
                                      image["problem"], allow_live=evidence["process_running"], dump=dump.get("path", ""),
                                      dump_problem=dump.get("error", ""), process_name=evidence["process"].get("name", ""))
            evidence["checks"][name] = record
            yield {"type": "plugin-complete", "plugin": name, "record": record}
        case.steps["checks"] = time.perf_counter() - started
        yield {"type": "session-complete"}

    return event_stream(events())


@app.route("/api/forensics/verdict", methods=["POST"])
def forensics_verdict():
    """Stream Agent 2's verdict for a case and save the whole case as JSON."""
    case = open_case()
    if not case.evidence["checks"]:
        raise ApiError("No checks have run for this case.", 409)

    def events():
        system, user, meta = judge.agent2_prompt(case.evidence, case.evidence["checks"], case.agent1.get("report"))
        for item in stream(case.settings, system, user, judge.AGENT2_MAX_TOKENS, json_mode=True):
            if isinstance(item, LLMResult):
                case.agent2 = {**judge.read_agent2(item), **meta}
                case.steps["agent2"] = item.latency_s
            else:
                yield {"content": item}
        case.saved_to = case.save(config.RESULTS_DIR)
        emit_log(f"Verdict saved: {case.saved_to.name}")
        yield {"type": "result", "case_id": case.id, "saved_to": str(case.saved_to), "latency": case.latency(),
               **{k: case.agent2[k] for k in ("decision", "risk_score", "verdict", "error", "attack_stage", "llm",
                                              "redacted", "instruction_like_text")}}

    return event_stream(events())


@app.route("/api/forensics/report", methods=["POST"])
def forensics_report():
    """Write the finished case as an HTML page next to its JSON file, and open it."""
    case = open_case()
    if not case.saved_to:
        raise ApiError("This case has no verdict yet.", 409)
    record = json.loads(case.saved_to.read_text(encoding="utf-8"))
    path = case_report.write(record, case.saved_to.with_suffix(".html"))
    if os.name == "nt":
        os.startfile(path)
    emit_log(f"Report exported: {path}")
    return jsonify({"path": str(path)})


# ── language model ───────────────────────────────────────────────────────────

def _stays_on_host(url: str) -> bool:
    return bool(re.match(r"https?://(localhost|127\.0\.0\.1|\[::1\])(:|/|$)", url or LOCAL_BASE_URL))


@app.route("/api/llm/config")
def get_llm_config():
    try:
        settings = llm_settings()
        current = {"provider": settings.provider, "model": settings.model, "base_url": settings.base_url, "ready": True, "problem": ""}
    except LLMError as exc:
        current = {"provider": "openai", "model": "", "base_url": "",
                   **{k: v for k, v in load_saved_settings().items() if v}, "ready": False, "problem": str(exc)}
    return jsonify({**current, "providers": PROVIDERS, "default_local_url": LOCAL_BASE_URL,
                    "saved_keys": [name for name in keystore.ENV_NAMES if keystore.load(name)],
                    "sends_data_off_host": current["provider"] != "local" or not _stays_on_host(current["base_url"])})


@app.route("/api/llm/config", methods=["POST"])
def set_llm_config():
    data = body()
    provider, key = str(data.get("provider") or ""), str(data.get("apiKey") or "").strip()
    try:
        save_settings(provider, str(data.get("model") or "").strip(), str(data.get("base_url") or "").strip())
        if key and provider in keystore.ENV_NAMES:
            keystore.save(provider, key)
    except (ValueError, keystore.KeyStoreError) as exc:
        raise ApiError(str(exc))
    return get_llm_config()


@app.route("/api/llm/key", methods=["DELETE"])
def delete_llm_key():
    try:
        keystore.clear(str(request.args.get("provider") or ""))
    except keystore.KeyStoreError as exc:
        raise ApiError(str(exc))
    return get_llm_config()


def run() -> None:
    if not acquisition.is_admin():
        logger.warning("Not running as administrator: RAM capture asks for permission, and some processes cannot be dumped.")
    socketio.run(app, host=config.API_HOST, port=config.API_PORT, debug=False, allow_unsafe_werkzeug=True)


if __name__ == "__main__":
    run()
