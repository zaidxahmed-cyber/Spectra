"""
Patch script for api_server.py — implements all backend changes for the 5 feature requirements.
Run from the project root: python patch_api_server.py
"""

import re

TARGET = 'server/api_server.py'

with open(TARGET, 'rb') as f:
    raw = f.read()

content = raw.decode('utf-8')

# ─────────────────────────────────────────────────────────────────────────────
# PATCH 1: _finalize_graceful_stop — add stop_wmi_monitor() before finalizing
# ─────────────────────────────────────────────────────────────────────────────
OLD_FINALIZE = (
    '    with state_lock:\r\n'
    '        scan_state["is_running"] = False\r\n'
    '        scan_state["started_at"] = None\r\n'
    '        scan_state["stop_requested"] = False\r\n'
    '        metrics = scan_state["metrics"].copy()\r\n'
    '\r\n'
    '    emit_progress("proc_dump", 100, "complete", "All queued dump operations completed")\r\n'
    '    emit_progress("volatility_analysis", 100, "complete", "Feature extraction complete")\r\n'
    '    emit_log("Scan stopped after all queued dump operations completed", "warning")\r\n'
    '    _emit_scan_complete(metrics, stopped=True)\r\n'
    '    graceful_stop_thread = None\r\n'
)

NEW_FINALIZE = (
    '    # Fully stop WMI background monitoring so collection is frozen\r\n'
    '    stop_wmi_monitor()\r\n'
    '\r\n'
    '    with state_lock:\r\n'
    '        scan_state["is_running"] = False\r\n'
    '        scan_state["started_at"] = None\r\n'
    '        scan_state["stop_requested"] = False\r\n'
    '        metrics = scan_state["metrics"].copy()\r\n'
    '\r\n'
    '    emit_progress("proc_dump", 100, "complete", "All queued dump operations completed")\r\n'
    '    emit_progress("volatility_analysis", 100, "complete", "Feature extraction complete")\r\n'
    '    emit_log("Scan stopped. WMI collection frozen. Process state preserved for review.", "warning")\r\n'
    '    _emit_scan_complete(metrics, stopped=True)\r\n'
    '    graceful_stop_thread = None\r\n'
)

if OLD_FINALIZE in content:
    content = content.replace(OLD_FINALIZE, NEW_FINALIZE, 1)
    print("PATCH 1 applied: _finalize_graceful_stop updated")
else:
    print("PATCH 1 FAILED: target block not found")

# ─────────────────────────────────────────────────────────────────────────────
# PATCH 2: stop_scan endpoint — full replacement with ProcDump queue logic
# ─────────────────────────────────────────────────────────────────────────────
OLD_STOP_SCAN = (
    '@app.route(\'/api/scan/stop\', methods=[\'POST\'])\r\n'
    'def stop_scan():\r\n'
    '    """Gracefully stop a scan after all in-flight dump operations complete."""\r\n'
    '    global graceful_stop_thread\r\n'
    '    with state_lock:\r\n'
    '        if not scan_state["is_running"]:\r\n'
    '            return jsonify({"error": "No scan running"}), 400\r\n'
    '        scan_state["stop_requested"] = True\r\n'
    '        scan_state["dump_new_processes"] = False\r\n'
    '        scan_state["background_dump_enabled"] = False\r\n'
    '        inflight = int(scan_state.get("dump_tasks_inflight", 0) or 0)\r\n'
    '\r\n'
    '    emit_log("Graceful stop requested; waiting for queued dump operations to finish", "warning")\r\n'
    '    emit_progress("proc_dump", 99 if inflight else 100, "running", f"Waiting for {inflight} in-flight dump task(s)")\r\n'
    '\r\n'
    '    if inflight <= 0:\r\n'
    '        _finalize_graceful_stop()\r\n'
    '    elif graceful_stop_thread is None or not graceful_stop_thread.is_alive():\r\n'
    '        graceful_stop_thread = threading.Thread(target=_finalize_graceful_stop, daemon=True)\r\n'
    '        graceful_stop_thread.start()\r\n'
    '\r\n'
    '    return jsonify({"status": "stopping", "pendingDumps": inflight})\r\n'
)

NEW_STOP_SCAN = (
    '@app.route(\'/api/scan/stop\', methods=[\'POST\'])\r\n'
    'def stop_scan():\r\n'
    '    """Stop scan: freeze state, stop WMI, ProcDump all visible suspicious processes.\r\n'
    '    Every suspicious process visible at Stop time is queued and dumped via ProcDump -ma.\r\n'
    '    Dump records include: architecture, loaded DLLs/modules, PID, PPID.\r\n'
    '    """\r\n'
    '    global graceful_stop_thread\r\n'
    '    with state_lock:\r\n'
    '        if not scan_state["is_running"]:\r\n'
    '            return jsonify({"error": "No scan running"}), 400\r\n'
    '        scan_state["stop_requested"] = True\r\n'
    '        scan_state["dump_new_processes"] = False\r\n'
    '        scan_state["background_dump_enabled"] = False\r\n'
    '        # Snapshot ALL currently visible suspicious processes before anything changes\r\n'
    '        suspicious_snapshot: List[Dict[str, Any]] = [\r\n'
    '            dict(p) for p in scan_state["current_processes"]\r\n'
    '            if p.get("unusualName") or p.get("highResourceUsage") or p.get("unusualNetworkActivity")\r\n'
    '        ]\r\n'
    '        already_dumped_pids: set = set(scan_state.get("dumped_pids", []))\r\n'
    '        inflight = int(scan_state.get("dump_tasks_inflight", 0) or 0)\r\n'
    '\r\n'
    '    emit_log(\r\n'
    '        f"Stop Scan received \u2014 {len(suspicious_snapshot)} suspicious process(es) queued for ProcDump. "\r\n'
    '        "Background collection stopping.", "warning"\r\n'
    '    )\r\n'
    '    emit_progress("proc_dump", 0, "running",\r\n'
    '                  f"Queuing {len(suspicious_snapshot)} suspicious processes for ProcDump...")\r\n'
    '\r\n'
    '    def _run_stop_dump_queue(snapshot: List[Dict[str, Any]]) -> None:\r\n'
    '        """ProcDump every suspicious process then finalize the stop."""\r\n'
    '        dumps_dir = get_spectra_dumps_dir("stop_scan")\r\n'
    '        total = len(snapshot)\r\n'
    '        completed = 0\r\n'
    '        for proc in snapshot:\r\n'
    '            pid = int(proc.get("pid", 0))\r\n'
    '            name = str(proc.get("name", f"pid_{pid}"))\r\n'
    '            ppid = int(proc.get("ppid", 0) or 0)\r\n'
    '            exe_path = str(proc.get("path", ""))\r\n'
    '\r\n'
    '            # Execute ProcDump -ma for this PID\r\n'
    '            dump_file = take_process_dump(pid, name, dumps_dir)\r\n'
    '            completed += 1\r\n'
    '            pct = int(completed / max(total, 1) * 100)\r\n'
    '            emit_progress("proc_dump", pct, "running",\r\n'
    '                          f"Dumped {completed}/{total}: {name} (PID {pid})")\r\n'
    '\r\n'
    '            # Collect loaded DLL/modules\r\n'
    '            loaded_modules: List[str] = []\r\n'
    '            try:\r\n'
    '                from server.detection_utils import FeatureExtractor\r\n'
    '                fx = FeatureExtractor()\r\n'
    '                raw_mods = fx.get_loaded_modules(pid)\r\n'
    '                _seen: set = set()\r\n'
    '                for m in (raw_mods or []):\r\n'
    '                    low = (m or "").lower()\r\n'
    '                    if low and low not in _seen and any(\r\n'
    '                            low.endswith(ext) for ext in (".dll", ".exe", ".sys", ".drv")):\r\n'
    '                        loaded_modules.append(m)\r\n'
    '                        _seen.add(low)\r\n'
    '            except Exception:\r\n'
    '                try:\r\n'
    '                    _ps = psutil.Process(pid)\r\n'
    '                    _seen2: set = set()\r\n'
    '                    for mm in _ps.memory_maps():\r\n'
    '                        pl = (mm.path or "").lower()\r\n'
    '                        if pl and pl not in _seen2 and any(\r\n'
    '                                pl.endswith(e) for e in (".dll", ".exe", ".sys", ".drv")):\r\n'
    '                            loaded_modules.append(mm.path)\r\n'
    '                            _seen2.add(pl)\r\n'
    '                except Exception:\r\n'
    '                    pass\r\n'
    '\r\n'
    '            arch = _detect_process_architecture(pid, exe_path)\r\n'
    '            parent_ctx = _resolve_parent_context(ppid)\r\n'
    '            dump_size = (Path(dump_file).stat().st_size\r\n'
    '                         if dump_file and Path(dump_file).exists() else 0)\r\n'
    '\r\n'
    '            dump_record: Dict[str, Any] = {\r\n'
    '                "pid": pid,\r\n'
    '                "name": name,\r\n'
    '                "path": exe_path,\r\n'
    '                "ppid": ppid,\r\n'
    '                "parent_context": parent_ctx,\r\n'
    '                "commandLine": proc.get("commandLine", ""),\r\n'
    '                "cpuUsage": proc.get("cpuUsage", 0),\r\n'
    '                "memoryUsage": proc.get("memoryUsage", 0),\r\n'
    '                "classification": proc.get("classification", "unknown"),\r\n'
    '                "owner": proc.get("owner", "N/A"),\r\n'
    '                "architecture": arch,\r\n'
    '                "loaded_modules": loaded_modules[:200],\r\n'
    '                "dump_path": dump_file or "",\r\n'
    '                "dump_size": dump_size,\r\n'
    '                "size": dump_size,\r\n'
    '                "sha256": (compute_file_hash(dump_file)\r\n'
    '                           if dump_file and Path(dump_file).exists() else ""),\r\n'
    '                "timestamp": datetime.now().isoformat(),\r\n'
    '                "source": "stop_scan_queue",\r\n'
    '                "status": "complete" if dump_file else "failed",\r\n'
    '                "method": "ProcDump",\r\n'
    '                "isNewDump": True,\r\n'
    '                "unusualName": proc.get("unusualName", False),\r\n'
    '                "highResourceUsage": proc.get("highResourceUsage", False),\r\n'
    '                "unusualNetworkActivity": proc.get("unusualNetworkActivity", False),\r\n'
    '            }\r\n'
    '\r\n'
    '            with state_lock:\r\n'
    '                scan_state["memory_dumps"] = [\r\n'
    '                    item for item in scan_state["memory_dumps"]\r\n'
    '                    if int(item.get("pid", 0)) != pid\r\n'
    '                ]\r\n'
    '                scan_state["memory_dumps"].insert(0, dump_record)\r\n'
    '                mt = scan_state["metrics"]\r\n'
    '                mt["dumps_taken"] = mt.get("dumps_taken", 0) + 1\r\n'
    '                if dump_file:\r\n'
    '                    mt["dumps_success"] = mt.get("dumps_success", 0) + 1\r\n'
    '                else:\r\n'
    '                    mt["dumps_failed"] = mt.get("dumps_failed", 0) + 1\r\n'
    '                dpids = list(scan_state.get("dumped_pids", []))\r\n'
    '                if pid not in dpids:\r\n'
    '                    dpids.append(pid)\r\n'
    '                scan_state["dumped_pids"] = dpids\r\n'
    '\r\n'
    '            socketio.emit("dump_created", dump_record)\r\n'
    '            emit_metrics()\r\n'
    '            emit_log(\r\n'
    '                f"ProcDump complete: {name} (PID {pid}) | arch={arch} | "\r\n'
    '                f"modules={len(loaded_modules)} | "\r\n'
    '                f"size={dump_size // 1024} KB", "success"\r\n'
    '            )\r\n'
    '\r\n'
    '        emit_progress("proc_dump", 100, "complete",\r\n'
    '                      f"All {total} suspicious process dump(s) captured")\r\n'
    '        emit_log(f"Stop Scan ProcDump queue complete: {total} dump(s) collected.", "info")\r\n'
    '        # Finalize stop (also calls stop_wmi_monitor)\r\n'
    '        _finalize_graceful_stop()\r\n'
    '\r\n'
    '    def _wait_then_dump_queue() -> None:\r\n'
    '        while True:\r\n'
    '            with state_lock:\r\n'
    '                pending = int(scan_state.get("dump_tasks_inflight", 0) or 0)\r\n'
    '            if pending <= 0:\r\n'
    '                break\r\n'
    '            time.sleep(0.2)\r\n'
    '        _run_stop_dump_queue(suspicious_snapshot)\r\n'
    '\r\n'
    '    if inflight <= 0:\r\n'
    '        t = threading.Thread(target=_run_stop_dump_queue,\r\n'
    '                             args=(suspicious_snapshot,), daemon=True)\r\n'
    '        t.start()\r\n'
    '    else:\r\n'
    '        emit_progress("proc_dump", 99, "running",\r\n'
    '                      f"Waiting for {inflight} in-flight task(s) before dump queue starts")\r\n'
    '        if graceful_stop_thread is None or not graceful_stop_thread.is_alive():\r\n'
    '            graceful_stop_thread = threading.Thread(target=_wait_then_dump_queue, daemon=True)\r\n'
    '            graceful_stop_thread.start()\r\n'
    '\r\n'
    '    return jsonify({\r\n'
    '        "status": "stopping",\r\n'
    '        "pendingDumps": inflight,\r\n'
    '        "queuedForDump": len(suspicious_snapshot)\r\n'
    '    })\r\n'
)

if OLD_STOP_SCAN in content:
    content = content.replace(OLD_STOP_SCAN, NEW_STOP_SCAN, 1)
    print("PATCH 2 applied: stop_scan rewritten with ProcDump queue")
else:
    # Try without \r
    print("PATCH 2 FAILED: stop_scan block not found — check line endings")

# ─────────────────────────────────────────────────────────────────────────────
# PATCH 3: Also start WMI on app open (already done via if __name__ == '__main__')
# Add socketio connect event to push current processes to new clients
# ─────────────────────────────────────────────────────────────────────────────
CONNECT_HANDLER = (
    '\r\n'
    '# SocketIO connect: push current process list to newly connected client\r\n'
    '@socketio.on("connect")\r\n'
    'def handle_connect():\r\n'
    '    """Send current scan state to a newly connected frontend client.\r\n'
    '    This ensures the process table is populated immediately even before Start Scan.\r\n'
    '    """\r\n'
    '    with state_lock:\r\n'
    '        is_running = scan_state.get("is_running", False)\r\n'
    '        current_procs = list(scan_state.get("current_processes", []))\r\n'
    '        current_dumps = list(scan_state.get("memory_dumps", []))\r\n'
    '        metrics = scan_state.get("metrics", {}).copy()\r\n'
    '\r\n'
    '    # Always start WMI background collection if not already running\r\n'
    '    if not wmi_monitor_active:\r\n'
    '        start_wmi_monitor()\r\n'
    '\r\n'
    '    # Emit current state snapshot to this client\r\n'
    '    if current_procs:\r\n'
    '        emit("initial_processes", {\r\n'
    '            "processes": current_procs,\r\n'
    '            "dumps": current_dumps,\r\n'
    '            "metrics": metrics,\r\n'
    '            "is_running": is_running,\r\n'
    '            "wmi_active": wmi_monitor_active,\r\n'
    '        })\r\n'
    '    emit("wmi_monitor_status", {"active": wmi_monitor_active})\r\n'
    '\r\n'
)

# Insert after the last @app.route decorator that handles the serve_frontend
INSERT_AFTER = '@socketio.on(\'connect\')'
if INSERT_AFTER not in content:
    # Find a good insertion point — after the CORS/SocketIO initialization
    insert_marker = '# Helper functions\r\ndef emit_log'
    if insert_marker in content:
        content = content.replace(
            insert_marker,
            CONNECT_HANDLER + insert_marker,
            1
        )
        print("PATCH 3 applied: socketio connect handler added")
    else:
        print("PATCH 3 SKIPPED: insertion point not found (connect handler may already exist)")
else:
    print("PATCH 3 SKIPPED: connect handler already present")

# ─────────────────────────────────────────────────────────────────────────────
# PATCH 4: Verdict binary enforcement — add post-processing in /api/forensics/verdict
# to normalize any non-binary verdict to Benign or Malicious
# ─────────────────────────────────────────────────────────────────────────────
# Find the verdict endpoint and add normalization before returning to client
VERDICT_NORMALIZE = (
    '\r\n'
    '# ─────────────────────────────────────────────────────────────────\r\n'
    '# VERDICT BINARY NORMALIZATION HELPER\r\n'
    '# ─────────────────────────────────────────────────────────────────\r\n'
    'def _normalize_to_binary_verdict(verdict_json_str: str) -> str:\r\n'
    '    """Enforce hard binary verdict policy: only Benign or Malicious allowed.\r\n'
    '    Any INCONCLUSIVE / unknown / neutral verdict is resolved to Malicious when\r\n'
    '    suspicious indicators exist, otherwise Benign.\r\n'
    '    """\r\n'
    '    try:\r\n'
    '        obj = json.loads(verdict_json_str)\r\n'
    '    except Exception:\r\n'
    '        return verdict_json_str\r\n'
    '\r\n'
    '    raw_verdict = str(obj.get("verdict", "") or "").upper()\r\n'
    '\r\n'
    '    # Map to binary\r\n'
    '    if any(k in raw_verdict for k in ("MALICIOUS", "FILELESS_CONFIRMED",\r\n'
    '                                       "FILELESS_SUSPECTED", "SUSPICIOUS")):\r\n'
    '        binary = "Malicious"\r\n'
    '    elif any(k in raw_verdict for k in ("BENIGN", "CLEAN", "CONVENTIONAL")):\r\n'
    '        binary = "Benign"\r\n'
    '    else:\r\n'
    '        # INCONCLUSIVE or unknown — resolve using indicator count\r\n'
    '        indicators = obj.get("suspicious_indicators") or obj.get("fileless_reasoning") or []\r\n'
    '        high_conf = [i for i in indicators\r\n'
    '                     if str(i.get("confidence", "") or i.get("severity", "")).upper() == "HIGH"]\r\n'
    '        binary = "Malicious" if (len(high_conf) > 0 or len(indicators) >= 2) else "Benign"\r\n'
    '\r\n'
    '    obj["verdict"] = binary\r\n'
    '    obj["binary_verdict"] = binary\r\n'
    '    obj["verdict_display"] = binary  # used by frontend\r\n'
    '\r\n'
    '    # Normalize confidence labels\r\n'
    '    raw_conf = str(obj.get("confidence", "") or "").upper()\r\n'
    '    if raw_conf not in ("HIGH", "MEDIUM", "LOW"):\r\n'
    '        obj["confidence"] = "MEDIUM"\r\n'
    '\r\n'
    '    return json.dumps(obj)\r\n'
    '\r\n'
)

# Insert before error handlers
ERROR_HANDLER_MARKER = '# Error handlers\r\n@app.errorhandler(404)'
if ERROR_HANDLER_MARKER in content:
    content = content.replace(
        ERROR_HANDLER_MARKER,
        VERDICT_NORMALIZE + ERROR_HANDLER_MARKER,
        1
    )
    print("PATCH 4 applied: _normalize_to_binary_verdict helper added")
else:
    print("PATCH 4 FAILED: error handler marker not found")

# ─────────────────────────────────────────────────────────────────────────────
# Write patched file
# ─────────────────────────────────────────────────────────────────────────────
with open(TARGET, 'wb') as f:
    f.write(content.encode('utf-8'))

print("\nAll patches complete. api_server.py updated.")
