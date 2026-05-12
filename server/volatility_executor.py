#!/usr/bin/env python3
"""
Volatility 3 Plugin Executor and Recommendation Engine
Executes real Volatility 3 plugins against full memory images and provides intelligent recommendations
"""

import json
import subprocess
import logging
import shlex
from pathlib import Path
from typing import Dict, List, Any, Optional
from datetime import datetime
import re

logger = logging.getLogger(__name__)

# Industry-standard Windows malware analysis plugins available in Volatility 3
VOLATILITY_PLUGINS = {
    # Process listing and tree
    "windows.pslist": {
        "name": "Process List",
        "description": "Lists all running processes with basic info (PID, PPID, name, path)",
        "categories": ["process_enumeration", "basics"],
        "use_cases": ["Identify all running processes", "Check for suspicious process trees"],
        "pid_filterable": True,
    },
    "windows.pstree": {
        "name": "Process Tree",
        "description": "Shows parent-child process relationships in tree format",
        "categories": ["process_enumeration", "parent_child"],
        "use_cases": ["Visualize process hierarchy", "Detect suspicious parent-child chains"],
        "pid_filterable": True,
    },
    # Hidden process detection
    "windows.psxview": {
        "name": "PsxView (Process Cross-View)",
        "description": "Detects hidden/unlinked processes by comparing multiple process listing methods",
        "categories": ["hidden_process_detection", "rootkit_detection"],
        "use_cases": ["Find processes hidden from normal enumeration", "Detect rootkit-based process hiding"],
        "pid_filterable": False,
    },
    "windows.handles": {
        "name": "Open Handles",
        "description": "Lists open file, registry, event, and other handles by process",
        "categories": ["handle_analysis", "behavioral"],
        "use_cases": ["Find what files/registry a process has open", "Detect suspicious file access"],
        "pid_filterable": True,
    },
    # Injected code and memory anomalies
    "windows.malfind": {
        "name": "Malfind (Malicious Find)",
        "description": "Detects injected code regions and suspicious VAD (virtual address descriptor) entries",
        "categories": ["code_injection", "memory_anomalies"],
        "use_cases": ["Find code injection indicators", "Detect RWX memory regions"],
        "pid_filterable": True,
    },
    "windows.vadinfo": {
        "name": "VAD Info",
        "description": "Displays Virtual Address Descriptors with protection flags and memory characteristics",
        "categories": ["memory_analysis", "code_injection"],
        "use_cases": ["Analyze memory protection patterns", "Find suspicious RWX regions"],
        "pid_filterable": True,
    },
    # DLL and module inspection
    "windows.dlllist": {
        "name": "DLL List",
        "description": "Lists all DLLs and loaded modules for a process",
        "categories": ["module_inspection", "dll_analysis"],
        "use_cases": ["Find injected or suspicious DLLs", "Detect DLL sideloading"],
        "pid_filterable": True,
    },
    "windows.ldrmodules": {
        "name": "LDR Modules (Loader Modules)",
        "description": "Detects unlinked/suspicious DLLs by comparing kernel module list with PEB (Process Environment Block)",
        "categories": ["dll_analysis", "code_injection"],
        "use_cases": ["Find DLLs hidden from normal enumeration", "Detect reflective DLL injection"],
        "pid_filterable": True,
    },
    "windows.impscan": {
        "name": "ImpScan (Import Scanner)",
        "description": "Scans process memory for imported functions and hooks",
        "categories": ["code_injection", "hooking"],
        "use_cases": ["Find suspicious API hooks", "Detect import address table (IAT) tampering"],
        "pid_filterable": True,
    },
    # Command-line and environment
    "windows.cmdline": {
        "name": "Command Line",
        "description": "Extracts command-line arguments for each process from PEB",
        "categories": ["command_analysis", "behavioral"],
        "use_cases": ["Find encoded/suspicious command lines", "Analyze process launch arguments"],
        "pid_filterable": True,
    },
    "windows.envars": {
        "name": "Environment Variables",
        "description": "Lists environment variables set for each process",
        "categories": ["behavioral", "process_context"],
        "use_cases": ["Find suspicious environment settings", "Trace process execution context"],
        "pid_filterable": True,
    },
    # Network analysis
    "windows.netscan": {
        "name": "Network Scanner",
        "description": "Lists all network connections (TCP/UDP) with process association",
        "categories": ["network_analysis", "behavioral"],
        "use_cases": ["Find suspicious network connections", "Detect C2 beaconing"],
        "pid_filterable": True,
    },
    "windows.netstat": {
        "name": "Netstat",
        "description": "Lists network connections in netstat-like format",
        "categories": ["network_analysis"],
        "use_cases": ["List network connections", "Find listening ports"],
        "pid_filterable": True,
    },
    # File and registry
    "windows.filescan": {
        "name": "File Scanner",
        "description": "Scans for file objects and their locations including deleted files",
        "categories": ["file_analysis"],
        "use_cases": ["Find file activity", "Detect deleted file references"],
        "pid_filterable": False,
    },
    "windows.registry.registryfiles": {
        "name": "Registry Files",
        "description": "Lists registry hive files loaded in memory",
        "categories": ["registry_analysis"],
        "use_cases": ["Find loaded registry hives", "Detect registry manipulation"],
        "pid_filterable": False,
    },
    "windows.registry.hivescan": {
        "name": "Hive Scan",
        "description": "Scans for registry hive signatures in memory",
        "categories": ["registry_analysis"],
        "use_cases": ["Locate registry hives", "Find unexpected hive locations"],
        "pid_filterable": False,
    },
    # Threat analysis
    "windows.cpuinfo": {
        "name": "CPU Info",
        "description": "Displays CPU information from processor context blocks",
        "categories": ["system_info"],
        "use_cases": ["System configuration analysis"],
        "pid_filterable": False,
    },
    "windows.services": {
        "name": "Services",
        "description": "Lists installed Windows services",
        "categories": ["persistence", "system_info"],
        "use_cases": ["Find malicious services", "Detect service-based persistence"],
        "pid_filterable": False,
    },
    "windows.drivers": {
        "name": "Drivers",
        "description": "Lists loaded kernel drivers",
        "categories": ["rootkit_detection", "system_info"],
        "use_cases": ["Find suspicious drivers", "Detect kernel-level malware"],
        "pid_filterable": False,
    },
    # YARA scanning
    "windows.yarascan": {
        "name": "YARA Scan",
        "description": "Scans memory against YARA rules",
        "categories": ["malware_detection", "pattern_matching"],
        "use_cases": ["Detect malware by signature", "Find known malicious patterns"],
        "pid_filterable": True,
    },
    # Privilegs and tokens
    "windows.privileges": {
        "name": "Privileges",
        "description": "Lists process token and privilege information",
        "categories": ["privilege_analysis", "behavioral"],
        "use_cases": ["Analyze privilege levels", "Detect privilege escalation"],
        "pid_filterable": True,
    },
    "windows.getservicesids": {
        "name": "Service SIDs",
        "description": "Lists Security Identifiers (SIDs) for services",
        "categories": ["privilege_analysis"],
        "use_cases": ["Analyze service identities", "Find anomalous service contexts"],
        "pid_filterable": False,
    },
}

class VolatilityRecommender:
    """Analyzes process characteristics and recommends relevant Volatility plugins"""

    def __init__(self):
        self.plugins = VOLATILITY_PLUGINS

    def analyze_and_recommend(self, process_info: Dict[str, Any], dump_metadata: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyze a process and its dump characteristics, recommend plugins
        
        Args:
            process_info: Process metadata (PID, name, path, command line, etc.)
            dump_metadata: Dump characteristics (size, architecture, modules loaded, etc.)
            
        Returns:
            Dict with recommended plugins prioritized by relevance
        """
        pid = process_info.get("pid")
        name = process_info.get("name", "")
        cmdline = process_info.get("commandLine", "").lower()
        path = process_info.get("path", "").lower()
        
        # Collect evidence indicators
        indicators = self._extract_indicators(process_info, dump_metadata)
        
        # Generate recommendations based on indicators
        recommendations = self._generate_recommendations(indicators, pid)
        
        return {
            "pid": pid,
            "process_name": name,
            "indicators": indicators,
            "recommended_plugins": recommendations,
            "analysis_summary": self._generate_summary(indicators, recommendations),
        }

    def _extract_indicators(self, process_info: Dict[str, Any], dump_metadata: Dict[str, Any]) -> Dict[str, List[str]]:
        """Extract suspicious indicators from process and dump data"""
        indicators = {
            "injection_indicators": [],
            "behavioral_flags": [],
            "network_flags": [],
            "persistence_flags": [],
            "privilege_flags": [],
            "stealth_flags": [],
            "execution_environment": [],
        }

        # Check for code injection indicators
        if self._has_injection_indicators(process_info, dump_metadata):
            indicators["injection_indicators"].extend([
                "unusual_vad_entries",
                "suspicious_memory_regions",
                "potential_code_injection",
            ])

        # Check behavioral flags
        cmdline = process_info.get("commandLine", "").lower()
        if any(sig in cmdline for sig in ["powershell", "cmd.exe", "wscript", "cscript", "rundll32", "regsvr32", "mshta"]):
            indicators["behavioral_flags"].append("lolbin_abuse_suspected")
            indicators["execution_environment"].append("script_interpreter_detected")

        if "encoded" in cmdline or "b64" in cmdline or "-e " in cmdline:
            indicators["behavioral_flags"].append("encoded_command_detected")
            indicators["execution_environment"].append("command_encoding_detected")

        # Check network activity
        network_conns = process_info.get("networkConnections", [])
        if network_conns:
            indicators["network_flags"].append(f"active_network_connections({len(network_conns)})")
            for conn in network_conns:
                remote = conn.get("remote", "").split(":")[0]
                if remote and remote not in ("127.0.0.1", "localhost", "::1"):
                    indicators["network_flags"].append(f"external_connection_to_{remote}")

        # Check for persistence mechanisms
        path = process_info.get("path", "").lower()
        if any(persist in path for persist in ["startup", "appdata", "temp", "users\\public"]):
            indicators["persistence_flags"].append("startup_location_detected")

        # Check execution context
        owner = process_info.get("owner", "").lower()
        if "system" in owner or "network service" in owner:
            indicators["privilege_flags"].append("system_context")
        elif "admin" in owner:
            indicators["privilege_flags"].append("admin_context")

        # Check for evasion/stealth
        name = process_info.get("name", "").lower()
        exe_name = Path(path).name.lower() if path else ""
        if "." not in name or name.count("_") > 2:
            indicators["stealth_flags"].append("suspicious_naming_pattern")

        return {k: v for k, v in indicators.items() if v}

    def _has_injection_indicators(self, process_info: Dict[str, Any], dump_metadata: Dict[str, Any]) -> bool:
        """Check if process shows signs of code injection"""
        # Check if process has unusual modules or memory characteristics
        modules = dump_metadata.get("loaded_modules", [])
        if not modules:
            return False

        # Check for mismatched DLL count (typical of injection)
        dll_count = sum(1 for m in modules if m.endswith((".dll", ".sys")))
        if dll_count > 50:  # Unusually high number of loaded DLLs
            return True

        # Check for uncommon DLLs that might indicate injection
        suspicious_patterns = ["clr", "jit", "managed", "mono"]
        for module in modules:
            if any(pattern in module.lower() for pattern in suspicious_patterns):
                return True

        return False

    def _generate_recommendations(self, indicators: Dict[str, List[str]], pid: Optional[int]) -> List[Dict[str, Any]]:
        """Generate prioritized plugin recommendations based on indicators"""
        recommendations = []
        seen_plugins = set()

        # Priority mapping: indicator type → list of plugins to use
        indicator_to_plugins = {
            "injection_indicators": [
                "windows.malfind",
                "windows.vadinfo",
                "windows.dlllist",
                "windows.ldrmodules",
                "windows.impscan",
                "windows.cmdline",
            ],
            "behavioral_flags": [
                "windows.cmdline",
                "windows.handles",
                "windows.envars",
                "windows.netscan",
            ],
            "network_flags": [
                "windows.netscan",
                "windows.netstat",
                "windows.cmdline",
                "windows.handles",
            ],
            "persistence_flags": [
                "windows.services",
                "windows.registry.hivescan",
                "windows.filescan",
            ],
            "privilege_flags": [
                "windows.privileges",
                "windows.handles",
                "windows.envars",
            ],
            "stealth_flags": [
                "windows.psxview",
                "windows.malfind",
                "windows.ldrmodules",
            ],
            "execution_environment": [
                "windows.cmdline",
                "windows.envars",
                "windows.handles",
                "windows.dlllist",
            ],
        }

        # Always include basic process context plugins
        priority_queue = [
            ("windows.pslist", 1, "Baseline process enumeration"),
            ("windows.cmdline", 1, "Command-line extraction"),
        ]

        # Add plugins based on detected indicators
        for indicator_type, plugins in indicator_to_plugins.items():
            if indicators.get(indicator_type):
                for i, plugin_name in enumerate(plugins):
                    if plugin_name not in seen_plugins:
                        priority = 2 if indicator_type == "injection_indicators" else 3
                        priority_queue.append((plugin_name, priority, f"Investigate {indicator_type.replace('_', ' ')}"))
                        seen_plugins.add(plugin_name)

        # Remove duplicates, keeping highest priority
        plugin_dict = {}
        for plugin_name, priority, reason in priority_queue:
            if plugin_name not in plugin_dict or priority < plugin_dict[plugin_name][1]:
                plugin_dict[plugin_name] = (plugin_name, priority, reason)

        # Sort by priority and convert to recommendation objects
        sorted_plugins = sorted(plugin_dict.values(), key=lambda x: (x[1], x[0]))
        
        for idx, (plugin_name, priority, reason) in enumerate(sorted_plugins, 1):
            if plugin_name in self.plugins:
                plugin_info = self.plugins[plugin_name]
                cmd = self._build_plugin_command(plugin_name, pid)
                recommendations.append({
                    "priority": idx,
                    "plugin_name": plugin_name,
                    "display_name": plugin_info["name"],
                    "description": plugin_info["description"],
                    "command": cmd,
                    "target_parameters": f"--pid {pid}" if pid and plugin_info.get("pid_filterable") else "",
                    "expected_findings": self._expected_findings(plugin_name),
                    "hypothesis_tested": reason,
                    "categories": plugin_info.get("categories", []),
                })

        return recommendations[:10]  # Return top 10 recommendations

    def _build_plugin_command(self, plugin_name: str, pid: Optional[int] = None) -> str:
        """Build the Volatility command for a plugin"""
        cmd = f"python vol.py -f <MEMORY_IMAGE> {plugin_name}"
        if pid and self.plugins[plugin_name].get("pid_filterable"):
            cmd += f" --pid {pid}"
        return cmd

    def _expected_findings(self, plugin_name: str) -> str:
        """Describe what we're looking for in plugin results"""
        findings_map = {
            "windows.malfind": "RWX memory regions, injected code boundaries, suspicious VAD entries",
            "windows.dlllist": "Unexpected/unsigned DLLs, DLLs from suspicious paths, memory-only injected DLLs",
            "windows.ldrmodules": "DLLs in PEB but not in kernel list (hidden DLLs), reflective injection indicators",
            "windows.cmdline": "Encoded commands, suspicious arguments, PowerShell abuse patterns",
            "windows.netscan": "External connections, unusual ports, beaconing patterns, C2 communication",
            "windows.pslist": "Parent-child chain anomalies, process naming inconsistencies",
            "windows.handles": "Suspicious file access, unusual registry keys, event objects for inter-process communication",
            "windows.psxview": "Processes in some lists but not others (rootkit-hidden processes)",
            "windows.vadinfo": "Suspicious memory protection flags (RWX/RX), allocation patterns",
            "windows.services": "Malicious service entries, suspicious service paths, service hijacking",
        }
        return findings_map.get(plugin_name, "Anomalies relevant to the analysis")

    def _generate_summary(self, indicators: Dict[str, List[str]], recommendations: List[Dict[str, Any]]) -> str:
        """Generate an analysis summary"""
        if not indicators:
            return "No significant behavioral indicators detected. Process appears benign."

        summary_parts = []
        if indicators.get("injection_indicators"):
            summary_parts.append(f"Code injection possible ({', '.join(indicators['injection_indicators'][:2])})")
        if indicators.get("behavioral_flags"):
            summary_parts.append(f"Suspicious behavior detected ({', '.join(indicators['behavioral_flags'][:2])})")
        if indicators.get("network_flags"):
            summary_parts.append(f"Network activity of interest ({', '.join(indicators['network_flags'][:2])})")
        if indicators.get("persistence_flags"):
            summary_parts.append(f"Potential persistence mechanisms ({', '.join(indicators['persistence_flags'][:2])})")

        summary = "; ".join(summary_parts) if summary_parts else "Process exhibits multiple suspicious characteristics"
        summary += f". Recommend {len(recommendations)} plugins for investigation."
        return summary
