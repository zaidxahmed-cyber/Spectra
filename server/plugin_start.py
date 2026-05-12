#!/usr/bin/env python3
"""DFIR Automation Bridge - Volatility 3 Plugin Runner."""

import datetime
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

TIMEOUT_SEC = 300
TARGET_PID = os.environ.get("VOL3_PID", "")
OUTPUT_DIR = os.environ.get("VOL3_OUTDIR", "vol3_output")

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

_PID_PLUGINS = {
    "windows.dlllist",
    "windows.handles",
    "windows.malfind",
    "windows.vadinfo",
    "windows.envars",
    "windows.ldrmodules",
    "windows.getsids",
    "windows.privileges",
    "windows.dumpfiles",
    "windows.memmap",
    "windows.cmdline",
}

DOCUMENTED_PLUGIN_WORKFLOW = [
    {
        "plugin": "windows.malfind",
        "priority": 1,
        "purpose": "Detect hidden or injected code within process memory.",
        "execution_standard": 'vol.py -f "full_memory_image.raw" windows.malfind --pid PID',
    },
    {
        "plugin": "windows.vadinfo",
        "priority": 2,
        "purpose": "Analyze virtual address descriptors for suspicious memory regions.",
        "execution_standard": 'vol.py -f "full_memory_image.raw" windows.vadinfo --pid PID',
    },
    {
        "plugin": "windows.netscan",
        "priority": 3,
        "purpose": "Identify live or historical network connections tied to suspicious activity.",
        "execution_standard": 'vol.py -f "full_memory_image.raw" windows.netscan',
    },
    {
        "plugin": "windows.netstat",
        "priority": 4,
        "purpose": "Verify network sockets, listeners, and related communications.",
        "execution_standard": 'vol.py -f "full_memory_image.raw" windows.netstat',
    },
    {
        "plugin": "windows.pslist",
        "priority": 5,
        "purpose": "Validate active processes and parent-child relationships.",
        "execution_standard": 'vol.py -f "full_memory_image.raw" windows.pslist',
    },
]

_CATALOG_CACHE: Optional[Dict[str, Any]] = None
_HELP_CACHE: dict[str, str] = {}


def _runtime_base() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    return Path(__file__).resolve().parent.parent


def _resolve_volatility_command() -> list[str]:
    import shutil

    # Explicit override via environment variable always wins
    env_override = os.environ.get("VOL3_PATH", "").strip()
    if env_override:
        override_path = Path(env_override)
        if override_path.exists():
            return [str(override_path.resolve())]
        return env_override.split()

    # In frozen (PyInstaller) mode: look for vol.exe bundled next to the app
    if getattr(sys, "frozen", False):
        meipass = Path(getattr(sys, "_MEIPASS", ""))
        for candidate in [meipass / "vol.exe", Path(sys.executable).parent / "vol.exe"]:
            if candidate.exists():
                return [str(candidate.resolve())]

    # Dev mode: vol.exe lives in the same Scripts/ dir as the python interpreter
    python_scripts_vol = Path(sys.executable).parent / "vol.exe"
    if python_scripts_vol.exists():
        return [str(python_scripts_vol.resolve())]

    # Check project tools/ directory
    base = _runtime_base()
    for candidate in [base / "tools" / "vol.exe", Path.cwd() / "tools" / "vol.exe"]:
        if candidate.exists():
            return [str(candidate.resolve())]

    # Search PATH
    found = shutil.which("vol") or shutil.which("vol.exe")
    if found:
        return [found]

    return ["vol.exe"]


VOL3_CMD = _resolve_volatility_command()


def _output_dir() -> Path:
    out = Path(OUTPUT_DIR)
    if not out.is_absolute():
        out = _runtime_base() / out
    out.mkdir(parents=True, exist_ok=True)
    return out


def _shell_join(parts: list[str]) -> str:
    return subprocess.list2cmdline(parts)


def _normalize_plugin_name(plugin_name: str) -> str:
    plugin = str(plugin_name or "").strip().lower()
    if not plugin:
        return plugin
    catalog = discover_volatility_plugins()
    if plugin in catalog:
        return plugin
    for candidate in catalog:
        if candidate.startswith(plugin + ".") or plugin.startswith(candidate + "."):
            return candidate
    return plugin


def _canonicalize_plugin_name(plugin_name: str) -> str:
    raw = str(plugin_name or "").strip()
    if not raw:
        return ""
    parts = [part for part in raw.split(".") if part]
    if len(parts) >= 2:
        tail = parts[-1].replace("_", "").lower()
        prev = parts[-2].replace("_", "").lower()
        if tail == prev:
            parts = parts[:-1]
    return ".".join(part.lower() for part in parts)


def _parse_available_plugins(help_text: str) -> list[str]:
    plugins: list[str] = []
    seen: set[str] = set()
    for line in help_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        token = stripped.split()[0]
        if "." not in token or token.startswith("volatility3.plugins."):
            continue
        plugin = _canonicalize_plugin_name(token)
        if "." not in plugin:
            continue
        if plugin in seen:
            continue
        seen.add(plugin)
        plugins.append(plugin)
    return plugins


def discover_volatility_plugins(force_refresh: bool = False) -> list[str]:
    global _CATALOG_CACHE
    if _CATALOG_CACHE and not force_refresh:
        return list(_CATALOG_CACHE.get("available_plugins", []))

    try:
        custom_plugins_path = str(_runtime_base() / "custom plugins")
        result = subprocess.run(
            list(VOL3_CMD) + ["-p", custom_plugins_path, "-h"],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        help_text = (result.stdout or "") + "\n" + (result.stderr or "")
    except Exception:
        help_text = ""

    available_plugins = _parse_available_plugins(help_text)
    _CATALOG_CACHE = {
        "available_plugins": available_plugins,
        "volatility_command": " ".join(VOL3_CMD),
        "documented_plugins": [entry["plugin"] for entry in DOCUMENTED_PLUGIN_WORKFLOW],
        "documented_workflow": DOCUMENTED_PLUGIN_WORKFLOW,
    }
    return list(available_plugins)


def get_volatility_catalog(force_refresh: bool = False) -> Dict[str, Any]:
    discover_volatility_plugins(force_refresh=force_refresh)
    return dict(_CATALOG_CACHE or {
        "available_plugins": [],
        "volatility_command": " ".join(VOL3_CMD),
        "documented_plugins": [entry["plugin"] for entry in DOCUMENTED_PLUGIN_WORKFLOW],
        "documented_workflow": DOCUMENTED_PLUGIN_WORKFLOW,
    })


def _plugin_help(plugin_name: str) -> str:
    normalized = _normalize_plugin_name(plugin_name)
    if normalized in _HELP_CACHE:
        return _HELP_CACHE[normalized]
    try:
        result = subprocess.run(
            list(VOL3_CMD) + [normalized, "--help"],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        output = (result.stdout or "") + "\n" + (result.stderr or "")
    except Exception:
        output = ""
    _HELP_CACHE[normalized] = output
    return output


def _plugin_supports_pid(plugin_name: str) -> bool:
    normalized = _normalize_plugin_name(plugin_name)
    if normalized in _PID_PLUGINS:
        return True
    help_text = _plugin_help(normalized)
    return "--pid" in help_text


def _parse_target_parameters(target_parameters: Optional[str]) -> list[str]:
    value = str(target_parameters or "").strip()
    if not value:
        return []
    try:
        tokens = shlex.split(value, posix=False)
    except ValueError:
        tokens = value.split()
    return tokens if any(str(token).startswith("-") for token in tokens) else []


def _vol(dump: str, plugin_name: str, pid: Optional[str] = None, extra: Optional[list[str]] = None, renderer: str = "json") -> list[str]:
    # Include custom plugins directory in search path
    custom_plugins_path = str(_runtime_base() / "custom plugins")
    # Do NOT add --offline: volatility needs to download symbol files on first run
    parts = list(VOL3_CMD) + ["-p", custom_plugins_path, "-q", "-r", renderer, "-f", dump, plugin_name]
    if pid:
        parts += ["--pid", str(pid)]
    if extra:
        parts += extra
    return parts


def build_plugin_command(plugin_key: str, dump: str, pid: str, target_parameters: Optional[str] = None, renderer: str = "pretty") -> Optional[list[str]]:
    normalized = _normalize_plugin_name(plugin_key)
    available_plugins = discover_volatility_plugins()
    if available_plugins and normalized not in available_plugins:
        return None

    extra_args = _parse_target_parameters(target_parameters)
    has_pid_arg = any(arg.lower() == "--pid" for arg in extra_args)
    use_pid = pid if pid and _plugin_supports_pid(normalized) and not has_pid_arg else None
    out_dir = str(_output_dir()) if OUTPUT_DIR else ""
    if normalized in {"windows.memmap", "windows.dumpfiles"} and out_dir and "-o" not in extra_args and "--output-dir" not in extra_args:
        extra_args += ["-o", out_dir]

    return _vol(dump, normalized, pid=use_pid, extra=extra_args, renderer=renderer)


def _normalize_dll_targets(dll_targets: Optional[Iterable[str]]) -> list[str]:
    normalized: list[str] = []
    seen: set[str] = set()
    for dll in dll_targets or []:
        value = str(dll or "").strip()
        if not value:
            continue
        key = value.lower()
        if key in seen:
            continue
        seen.add(key)
        normalized.append(value)
    return normalized


def build_dll_methodology(dll_targets: Optional[Iterable[str]], dump_file: str, pid: Optional[int] = None, proc_name: str = "") -> dict:
    dlls = _normalize_dll_targets(dll_targets)
    if not dlls:
        return {"steps": [], "commands": [], "summary": "No DLL execution targets were identified for this workflow."}

    commands: list[str] = []
    for dll in dlls:
        basename = os.path.basename(dll.strip('"'))
        commands.append(f'cmd /c dir /a "{dll}"')
        commands.append(f'cmd /c where /r C:\\ "{basename}"')

    return {
        "steps": [
            "Resolve the DLL inventory linked to the selected process context.",
            "Run CMD-based DLL inspection commands for each target before verdict generation.",
            "Correlate DLL findings with Volatility plugin output and the DFIR assessment.",
        ],
        "commands": commands,
        "summary": f"DLL triage methodology prepared for {proc_name or 'selected process'}{f' (PID {pid})' if pid else ''} using {len(dlls)} DLL target(s).",
        "dump_file": dump_file,
    }


def run_plugins(
    plugin_names: list[str],
    dump_file: str,
    dll_targets: Optional[Iterable[str]] = None,
    pid: Optional[int] = None,
    plugin_detail_map: Optional[Dict[str, Dict[str, Any]]] = None,
    timeout_sec: int = TIMEOUT_SEC,
) -> dict:
    pid_value = str(pid).strip() if pid not in (None, "") else (TARGET_PID.strip() if TARGET_PID else "")
    dlls = _normalize_dll_targets(dll_targets)
    output_dir = _output_dir() if OUTPUT_DIR else None

    results = {}
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

    print(f"\n{BOLD}{CYAN}{'=' * 70}{RESET}")
    print(f"{BOLD}{CYAN}  DFIR VOL3 PLUGIN RUNNER - {len(plugin_names)} plugin(s) queued{RESET}")
    print(f"{CYAN}  Vol   : {' '.join(VOL3_CMD)}{RESET}")
    print(f"{CYAN}  Dump  : {dump_file}{RESET}")
    print(f"{CYAN}  PID   : {pid_value if pid_value else '(none - full scan)'}{RESET}")
    print(f"{CYAN}  OutDir: {str(output_dir) if output_dir else '(no file output)'}{RESET}")
    print(f"{BOLD}{CYAN}{'=' * 70}{RESET}\n")

    for plugin_key in plugin_names:
        plugin_key = plugin_key.strip().lower()
        print(f"{YELLOW}[RUN] {plugin_key}{RESET}")

        plugin_detail = (plugin_detail_map or {}).get(plugin_key, {})
        target_parameters = plugin_detail.get("target_parameters") or plugin_detail.get("parameters") or ""
        inner_cmd = build_plugin_command(plugin_key, dump_file, pid_value, target_parameters=target_parameters)
        if inner_cmd is None:
            # Not in Volatility catalog — attempt live (psutil/winreg) fallback directly
            _fb_start = datetime.datetime.now()
            _fb_out = ""
            _fb_err = f"Plugin '{plugin_key}' not found in Volatility catalog."
            _fb_rc = -1
            try:
                try:
                    from custom_plugins_live import run_live_plugin as _rlp  # type: ignore
                except ImportError:
                    _live_path = _runtime_base() / "custom plugins" / "spectra_live.py"
                    import importlib.util as _ilu_fb
                    _spec_fb = _ilu_fb.spec_from_file_location("spectra_live", _live_path)
                    _mod_fb = _ilu_fb.module_from_spec(_spec_fb)
                    _spec_fb.loader.exec_module(_mod_fb)
                    _rlp = _mod_fb.run_live_plugin
                _pid_fb = int(pid_value) if pid_value and pid_value.isdigit() else 0
                _fb_data = _rlp(plugin_key, _pid_fb)
                import json as _json_fb
                _fb_out = _json_fb.dumps(_fb_data, indent=2)
                _fb_err = "vol unavailable — used psutil/winreg live analysis"
                _fb_rc = 0
                print(f"  {GREEN}[LIVE-FALLBACK] {plugin_key} live findings={_fb_data.get('total_findings', _fb_data.get('total_processes_flagged', 0))}{RESET}")
            except Exception as _fb_exc:
                _fb_err = f"Plugin '{plugin_key}' not mapped in runner; live fallback failed: {_fb_exc}"
                print(f"  {RED}[FALLBACK-FAILED] {plugin_key}: {_fb_exc}{RESET}")
            results[plugin_key] = {
                "command": f"live:{plugin_key}",
                "output": _fb_out,
                "error": _fb_err,
                "returncode": _fb_rc,
                "duration_s": (datetime.datetime.now() - _fb_start).total_seconds(),
                "saved_to": "",
            }
            continue

        shell_command = ["cmd", "/c", _shell_join(inner_cmd)] if os.name == "nt" else inner_cmd
        print(f"  {CYAN}CMD: {' '.join(shell_command)}{RESET}")

        start = datetime.datetime.now()
        try:
            # Prevent external bash/cmd windows from spawning with CREATE_NO_WINDOW
            flags = subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0
            proc = subprocess.run(shell_command, capture_output=True, text=True, timeout=timeout_sec, creationflags=flags)
            duration = (datetime.datetime.now() - start).total_seconds()
            stdout = proc.stdout or ""
            stderr = proc.stderr or ""
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            duration = float(timeout_sec)
            stdout = ""
            stderr = f"Plugin timed out after {timeout_sec}s."
            rc = -2
        except FileNotFoundError as exc:
            duration = 0.0
            stdout = ""
            stderr = f"Executable not found: {exc}"
            rc = -3
        except Exception as exc:
            duration = 0.0
            stdout = ""
            stderr = str(exc)
            rc = -4

        # ── Live-data fallback ─────────────────────────────────────────────
        # If vol.exe failed because of a missing/invalid symbol table, run the
        # psutil-based live runner which produces the same JSON output schema.
        try:
            from custom_plugins_live import is_symbol_error, run_live_plugin  # type: ignore
        except ImportError:
            try:
                live_path = _runtime_base() / "custom plugins" / "spectra_live.py"
                import importlib.util as _ilu
                _spec = _ilu.spec_from_file_location("spectra_live", live_path)
                _mod  = _ilu.module_from_spec(_spec)
                _spec.loader.exec_module(_mod)
                is_symbol_error = _mod.is_symbol_error
                run_live_plugin = _mod.run_live_plugin
            except Exception:
                is_symbol_error = None  # type: ignore
                run_live_plugin = None  # type: ignore

        _vol_failed = rc != 0 or not stdout.strip()
        _is_custom_plugin = plugin_key.startswith("spectra_")
        _should_live = (
            _vol_failed and run_live_plugin and (
                rc in (-2, -3, -4)                          # timeout / not-found / crash
                or _is_custom_plugin                        # always live-fallback for spectra_* plugins
                or (is_symbol_error and is_symbol_error(stderr))
            )
        )
        if _should_live:
            print(f"  {YELLOW}[LIVE-FALLBACK] Volatility unavailable (rc={rc}) — switching to psutil analysis{RESET}")
            try:
                _pid_int = int(pid_value) if pid_value and pid_value.isdigit() else 0
                _live_result = run_live_plugin(plugin_key, _pid_int)
                import json as _json
                stdout = _json.dumps(_live_result, indent=2)
                stderr = "live_fallback: no kernel symbols — used psutil/winreg analysis"
                rc = 0
                duration = (datetime.datetime.now() - start).total_seconds()
                print(f"  {GREEN}[LIVE] findings={_live_result.get('total_findings', _live_result.get('total_processes_flagged', 0))}{RESET}")
            except Exception as _le:
                print(f"  {RED}[LIVE-FALLBACK] Failed: {_le}{RESET}")
                stderr += f"\nLive fallback also failed: {_le}"

        saved_to = ""
        persisted = stdout if stdout else stderr
        if output_dir and persisted:
            safe_name = plugin_key.replace('.', '_')
            out_path = output_dir / f"{safe_name}_{timestamp}.txt"
            try:
                with open(out_path, "w", encoding="utf-8") as fh:
                    fh.write(f"Plugin   : {plugin_key}\n")
                    fh.write(f"Command  : {' '.join(shell_command)}\n")
                    fh.write(f"Dump     : {dump_file}\n")
                    fh.write(f"Timestamp: {timestamp}\n")
                    fh.write(f"Return   : {rc}\n")
                    fh.write("=" * 70 + "\n")
                    fh.write(persisted)
                saved_to = str(out_path)
            except OSError:
                pass

        results[plugin_key] = {
            "command": ' '.join(shell_command),
            "output": stdout,
            "error": stderr,
            "returncode": rc,
            "duration_s": round(duration, 2),
            "saved_to": saved_to,
        }

    if dlls:
        methodology = build_dll_methodology(dlls, dump_file, pid=int(pid_value) if pid_value.isdigit() else None)
        results["dll_methodology"] = {
            "command": "cmd /c",
            "output": "\n".join([
                methodology["summary"],
                "",
                *[f"{idx + 1}. {step}" for idx, step in enumerate(methodology["steps"])],
                "",
                *methodology["commands"],
            ]),
            "error": "",
            "returncode": 0,
            "duration_s": 0.0,
            "saved_to": "",
        }

    return results


def save_results_json(results: dict, path: Optional[str] = None) -> None:
    if path is None:
        path = str(_output_dir() / "vol3_results.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, ensure_ascii=False)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python plugin_start.py <dump_file> <plugin1> [plugin2 ...]")
        sys.exit(1)

    dump = sys.argv[1]
    plugins = sys.argv[2:]
    output = run_plugins(plugins, dump)
    out_json = "vol3_results.json"
    save_results_json(output, out_json)
    print(f"Results JSON written to: {out_json}")
