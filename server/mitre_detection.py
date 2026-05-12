"""
MITRE ATT&CK Detection Module for SPECTRA
Provides attack lifecycle stage identification and MITRE technique mapping
Based on the Argus research paper
"""

from typing import List, Dict, Any

# -------------------------------------------------------------------------
# MITRE ATT&CK Technique Mapping (Based on Argus Paper)
# -------------------------------------------------------------------------
MITRE_TECHNIQUES = {
    # Initial Stage - Reconnaissance & Initial Access
    "T1566.001": {
        "name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "stage": "initial",
        "indicators": ["suspicious_email_attachment", "macro_enabled_document"]
    },
    
    # Pre-operational Stage - Execution
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "stage": "pre-operational",
        "indicators": ["powershell.exe", "-encodedcommand", "-enc", "invoke-expression", "iex", "downloadstring", "frombase64string"]
    },
    "T1059.003": {
        "name": "Command and Scripting Interpreter: Windows Command Shell",
        "tactic": "Execution",
        "stage": "pre-operational",
        "indicators": ["cmd.exe", "/c", "batch_script"]
    },
    "T1059.005": {
        "name": "Command and Scripting Interpreter: Visual Basic",
        "tactic": "Execution",
        "stage": "pre-operational",
        "indicators": ["wscript.exe", "cscript.exe", ".vbs", ".vbe"]
    },
    "T1059.007": {
        "name": "Command and Scripting Interpreter: JavaScript",
        "tactic": "Execution",
        "stage": "pre-operational",
        "indicators": ["mshta.exe", ".js", ".jse", "javascript"]
    },
    "T1106": {
        "name": "Native API",
        "tactic": "Execution",
        "stage": "pre-operational",
        "indicators": ["virtualalloc", "virtualallocex", "writeprocessmemory", "createremotethread"]
    },
    
    # Pre-operational Stage - Persistence
    "T1053.005": {
        "name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Persistence",
        "stage": "pre-operational",
        "indicators": ["schtasks", "/create", "taskschd.msc"]
    },
    "T1547.001": {
        "name": "Boot or Logon Autostart Execution: Registry Run Keys",
        "tactic": "Persistence",
        "stage": "pre-operational",
        "indicators": ["currentversion\\\\run", "currentversion\\\\runonce"]
    },
    
    # Pre-operational Stage - Privilege Escalation
    "T1055": {
        "name": "Process Injection",
        "tactic": "Privilege Escalation",
        "stage": "pre-operational",
        "indicators": ["page_execute_readwrite", "virtualalloc", "writeprocessmemory", "createremotethread", "ntunmapviewofsection"]
    },
    "T1055.001": {
        "name": "Process Injection: Dynamic-link Library Injection",
        "tactic": "Privilege Escalation",
        "stage": "pre-operational",
        "indicators": ["loadlibrary", "dll_injection"]
    },
    "T1055.012": {
        "name": "Process Injection: Process Hollowing",
        "tactic": "Privilege Escalation",
        "stage": "pre-operational",
        "indicators": ["ntunmapviewofsection", "process_hollowing", "suspended_process"]
    },
    
    # Pre-operational Stage - Defense Evasion
    "T1112": {
        "name": "Modify Registry",
        "tactic": "Defense Evasion",
        "stage": "pre-operational",
        "indicators": ["reg.exe", "add", "hklm", "hkcu", "hkcr", "regwrite"]
    },
    "T1027": {
        "name": "Obfuscated Files or Information",
        "tactic": "Defense Evasion",
        "stage": "pre-operational",
        "indicators": ["base64", "encoded", "obfuscated", "packed"]
    },
    "T1027.011": {
        "name": "Obfuscated Files or Information: Fileless Storage",
        "tactic": "Defense Evasion",
        "stage": "pre-operational",
        "indicators": ["registry_storage", "wmi_storage"]
    },
    "T1218.005": {
        "name": "System Binary Proxy Execution: Mshta",
        "tactic": "Defense Evasion",
        "stage": "pre-operational",
        "indicators": ["mshta.exe"]
    },
    "T1218.010": {
        "name": "System Binary Proxy Execution: Regsvr32",
        "tactic": "Defense Evasion",
        "stage": "pre-operational",
        "indicators": ["regsvr32.exe", "/s", "/i"]
    },
    "T1218.011": {
        "name": "System Binary Proxy Execution: Rundll32",
        "tactic": "Defense Evasion",
        "stage": "pre-operational",
        "indicators": ["rundll32.exe"]
    },
    
    # Operational Stage - Credential Access
    "T1555.004": {
        "name": "Credentials from Password Stores: Windows Credential Manager",
        "tactic": "Credential Access",
        "stage": "operational",
        "indicators": ["invoke-wcmdump", "credential_manager", "vaultcmd"]
    },
    "T1003": {
        "name": "OS Credential Dumping",
        "tactic": "Credential Access",
        "stage": "operational",
        "indicators": ["mimikatz", "lsass", "credential_dump"]
    },
    
    # Operational Stage - Discovery
    "T1057": {
        "name": "Process Discovery",
        "tactic": "Discovery",
        "stage": "operational",
        "indicators": ["tasklist", "get-process", "ps"]
    },
    "T1082": {
        "name": "System Information Discovery",
        "tactic": "Discovery",
        "stage": "operational",
        "indicators": ["systeminfo", "get-computerinfo"]
    },
    "T1083": {
        "name": "File and Directory Discovery",
        "tactic": "Discovery",
        "stage": "operational",
        "indicators": ["dir", "ls", "get-childitem"]
    },
    
    # Operational Stage - Lateral Movement
    "T1021.006": {
        "name": "Remote Services: Windows Remote Management",
        "tactic": "Lateral Movement",
        "stage": "operational",
        "indicators": ["winrm", "invoke-command", "enter-pssession"]
    },
    
    # Operational Stage - Collection
    "T1005": {
        "name": "Data from Local System",
        "tactic": "Collection",
        "stage": "operational",
        "indicators": ["file_collection", "data_staging"]
    },
    
    # Operational Stage - Command and Control
    "T1071.001": {
        "name": "Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "stage": "operational",
        "indicators": ["http", "https", "c2_communication"]
    },
    "T1571": {
        "name": "Non-Standard Port",
        "tactic": "Command and Control",
        "stage": "operational",
        "indicators": ["non_standard_port", "unusual_port"]
    },
    
    # Final Stage - Exfiltration
    "T1041": {
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "stage": "final",
        "indicators": ["data_exfiltration", "c2_channel"]
    },
    
    # Final Stage - Impact
    "T1529": {
        "name": "System Shutdown/Reboot",
        "tactic": "Impact",
        "stage": "final",
        "indicators": ["shutdown", "reboot", "exitwindowsex"]
    },
    "T1486": {
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "stage": "final",
        "indicators": ["ransomware", "encryption", "file_encrypted"]
    }
}

# Attack lifecycle stage priorities (for determining overall stage)
STAGE_PRIORITY = {
    "initial": 1,
    "pre-operational": 2,
    "operational": 3,
    "final": 4
}

# Feature explanation templates
FEATURE_EXPLANATIONS = {
    "powershell_encoded": "PowerShell executing with encoded command flag, commonly used to hide malicious scripts",
    "powershell_downloadstring": "PowerShell downloading content from remote server, potential payload download",
    "mshta_execution": "MSHTA.exe executing, often abused to run malicious HTA files or scripts",
    "wscript_execution": "Windows Script Host executing, may be running malicious VBScript or JScript",
    "registry_run_key": "Registry Run key modification detected, establishing persistence mechanism",
    "registry_suspicious": "Suspicious registry modification in security-sensitive location",
    "process_injection": "Code injection detected with RWX memory permissions, typical of malware injection",
    "process_hollowing": "Process hollowing indicators found, malware replacing legitimate process memory",
    "unusual_parent": "Process spawned by unusual parent, potential process chain hijacking",
    "unusual_path": "Executable running from non-standard location (user/temp directory)",
    "high_entropy": "High entropy data detected in memory, possible encrypted or packed payload",
    "suspicious_network": "Unusual network connections to non-standard ports detected",
    "cmd_execution": "Command shell execution with suspicious parameters",
    "scheduled_task": "Scheduled task creation detected, potential persistence mechanism",
    "dll_injection": "DLL injection indicators detected",
    "credential_access": "Credential access attempt detected",
    "lateral_movement": "Lateral movement indicators detected",
    "data_collection": "Data collection activity detected",
    "c2_communication": "Command and control communication detected",
    "data_exfiltration": "Data exfiltration activity detected",
    "unusual_process_name": "Process name exhibits suspicious patterns (very short, high digit ratio, or mimics system process)",
    "system_info_discovery": "System information discovery activity detected",
    "process_discovery": "Process enumeration activity detected"
}


def detect_mitre_techniques(proc_rec: Dict[str, Any], analysis_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Detect MITRE ATT&CK techniques based on process behavior and analysis data.
    Returns list of detected techniques with IDs, names, tactics, and stages.
    """
    detected_techniques = []
    detected_ids = set()
    
    # Get process information
    name = (proc_rec.get("Name") or "").lower()
    exe_path = (proc_rec.get("ExecutablePath") or "").lower()
    cmdline = (proc_rec.get("CommandLine") or "").lower()
    
    # Check each MITRE technique
    for tech_id, tech_info in MITRE_TECHNIQUES.items():
        indicators = tech_info["indicators"]
        matched = False
        
        # Check if any indicator matches
        for indicator in indicators:
            indicator_lower = indicator.lower()
            
            # Check in process name
            if indicator_lower in name:
                matched = True
                break
            
            # Check in executable path
            if indicator_lower in exe_path:
                matched = True
                break
            
            # Check in command line
            if indicator_lower in cmdline:
                matched = True
                break
            
            # Check in analysis data
            if analysis_data:
                # Check parent anomaly
                parent_anom = analysis_data.get("parent_anomaly", {})
                if parent_anom.get("anomaly") and indicator_lower in str(parent_anom.get("reason", "")).lower():
                    matched = True
                    break
                
                # Check execution path deviation
                exec_dev = analysis_data.get("exec_path_deviation", {})
                if exec_dev.get("deviation") and indicator_lower in str(exec_dev.get("reason", "")).lower():
                    matched = True
                    break
                
                # Check injection heuristic
                injection = analysis_data.get("injection_heuristic", {})
                if injection.get("injection"):
                    if indicator_lower in ["virtualalloc", "writeprocessmemory", "page_execute_readwrite"]:
                        matched = True
                        break
                
                # Check hollowing heuristic
                hollowing = analysis_data.get("hollowing_heuristic", {})
                if hollowing.get("hollowing"):
                    if indicator_lower in ["ntunmapviewofsection", "process_hollowing"]:
                        matched = True
                        break
                
                # Check network heuristic
                network = analysis_data.get("network_heuristic", {})
                if network.get("network_suspicious"):
                    if indicator_lower in ["non_standard_port", "unusual_port", "c2_communication"]:
                        matched = True
                        break
                
                # Check registry persistence
                registry = analysis_data.get("registry_persistence", {})
                if registry:
                    if indicator_lower in ["hklm", "hkcu", "hkcr", "reg.exe", "regwrite"]:
                        matched = True
                        break
        
        if matched and tech_id not in detected_ids:
            detected_techniques.append({
                "id": tech_id,
                "name": tech_info["name"],
                "tactic": tech_info["tactic"],
                "stage": tech_info["stage"]
            })
            detected_ids.add(tech_id)
    
    return detected_techniques


def determine_attack_stage(mitre_techniques: List[Dict[str, Any]]) -> str:
    """
    Determine the attack lifecycle stage based on detected MITRE techniques.
    Returns: "initial", "pre-operational", "operational", "final", or "benign"
    """
    if not mitre_techniques:
        return "benign"
    
    # Get the highest priority stage
    max_priority = 0
    attack_stage = "benign"
    
    for technique in mitre_techniques:
        stage = technique.get("stage", "benign")
        priority = STAGE_PRIORITY.get(stage, 0)
        if priority > max_priority:
            max_priority = priority
            attack_stage = stage
    
    return attack_stage


def generate_feature_explanations(proc_rec: Dict[str, Any], analysis_data: Dict[str, Any], mitre_techniques: List[Dict[str, Any]]) -> List[str]:
    """
    Generate human-readable feature explanations based on detected behaviors.
    """
    explanations = []
    
    name = (proc_rec.get("Name") or "").lower()
    cmdline = (proc_rec.get("CommandLine") or "").lower()
    exe_path = (proc_rec.get("ExecutablePath") or "").lower()
    
    # PowerShell-related explanations
    if "powershell" in name:
        explanations.append("PowerShell execution detected (T1059.001 - Command and Scripting Interpreter)")
        if "-enc" in cmdline or "-encodedcommand" in cmdline:
            explanations.append(FEATURE_EXPLANATIONS["powershell_encoded"])
        if "downloadstring" in cmdline:
            explanations.append(FEATURE_EXPLANATIONS["powershell_downloadstring"])
        if "get-computerinfo" in cmdline or "systeminfo" in cmdline:
            explanations.append("System information discovery detected (T1082)")
        if "get-process" in cmdline or "tasklist" in cmdline:
            explanations.append("Process discovery detected (T1057)")
        if "invoke-expression" in cmdline or "iex" in cmdline:
            explanations.append("Dynamic code execution detected via Invoke-Expression")
    
    # Script execution explanations
    if "mshta.exe" in name:
        explanations.append(FEATURE_EXPLANATIONS["mshta_execution"])
    if "wscript.exe" in name or "cscript.exe" in name:
        explanations.append(FEATURE_EXPLANATIONS["wscript_execution"])
    if "cmd.exe" in name and ("/c" in cmdline or "/k" in cmdline):
        explanations.append(FEATURE_EXPLANATIONS["cmd_execution"])
    
    # Analysis-based explanations
    if analysis_data:
        # Parent anomaly
        parent_anom = analysis_data.get("parent_anomaly", {})
        if parent_anom.get("anomaly"):
            explanations.append(FEATURE_EXPLANATIONS["unusual_parent"])
        
        # Execution path deviation
        exec_dev = analysis_data.get("exec_path_deviation", {})
        if exec_dev.get("deviation"):
            explanations.append(FEATURE_EXPLANATIONS["unusual_path"])
        
        # Registry persistence
        registry = analysis_data.get("registry_persistence", {})
        if registry:
            if any("run" in str(k).lower() for k in registry.keys()):
                explanations.append(FEATURE_EXPLANATIONS["registry_run_key"])
            else:
                explanations.append(FEATURE_EXPLANATIONS["registry_suspicious"])
        
        # Injection
        injection = analysis_data.get("injection_heuristic", {})
        if injection.get("injection"):
            explanations.append(FEATURE_EXPLANATIONS["process_injection"])
        
        # Hollowing
        hollowing = analysis_data.get("hollowing_heuristic", {})
        if hollowing.get("hollowing"):
            explanations.append(FEATURE_EXPLANATIONS["process_hollowing"])
        
        # Network
        network = analysis_data.get("network_heuristic", {})
        if network.get("network_suspicious"):
            explanations.append(FEATURE_EXPLANATIONS["suspicious_network"])
        
        # Entropy
        entropy_hits = analysis_data.get("entropy_hits", [])
        if len(entropy_hits) > 0:
            explanations.append(FEATURE_EXPLANATIONS["high_entropy"])
    
    # Add MITRE technique-based explanations
    for technique in mitre_techniques:
        tactic = technique.get("tactic", "")
        if "Credential Access" in tactic:
            if FEATURE_EXPLANATIONS["credential_access"] not in explanations:
                explanations.append(FEATURE_EXPLANATIONS["credential_access"])
        elif "Lateral Movement" in tactic:
            if FEATURE_EXPLANATIONS["lateral_movement"] not in explanations:
                explanations.append(FEATURE_EXPLANATIONS["lateral_movement"])
        elif "Collection" in tactic:
            if FEATURE_EXPLANATIONS["data_collection"] not in explanations:
                explanations.append(FEATURE_EXPLANATIONS["data_collection"])
        elif "Command and Control" in tactic:
            if FEATURE_EXPLANATIONS["c2_communication"] not in explanations:
                explanations.append(FEATURE_EXPLANATIONS["c2_communication"])
        elif "Exfiltration" in tactic:
            if FEATURE_EXPLANATIONS["data_exfiltration"] not in explanations:
                explanations.append(FEATURE_EXPLANATIONS["data_exfiltration"])
    
    return explanations
