/*
  SPECTRA YARA rules for fileless malware indicators in process memory dumps.
  Aligned with Argus paper (Singh & Tripathy, Computers & Security, 2025).
  IMPORTANT: filesize conditions removed — ProcDump dumps are 1 MB to 930 MB.
  filesize in YARA refers to the file being scanned (the dump), not matched region.
*/

rule Fileless_PowerShell_Encoded
{
    meta:
        description = "Encoded/obfuscated PowerShell invocations in process memory"
        reference   = "MITRE T1059.001 - Command and Scripting Interpreter: PowerShell"
        confidence  = 8
    strings:
        $s1 = "-EncodedCommand" nocase wide ascii
        $s2 = "EncodedCommand" nocase wide ascii
        $s3 = "FromBase64String" nocase wide ascii
        $s4 = "Invoke-Expression" nocase wide ascii
        $s5 = "IEX " nocase wide ascii
        $s6 = "DownloadString" nocase wide ascii
        $s7 = "-enc " nocase wide ascii
    condition:
        any of ($s*)
}

rule Fileless_MSHTA_WScript_LOLBIN
{
    meta:
        description = "Living-off-the-Land binaries used by fileless malware"
        reference   = "MITRE T1218 - System Binary Proxy Execution"
        confidence  = 7
    strings:
        $mshta   = "mshta.exe" nocase wide ascii
        $wscript = "wscript.exe" nocase wide ascii
        $cscript = "cscript.exe" nocase wide ascii
        $regsvr  = "regsvr32.exe" nocase wide ascii
        $rundll  = "rundll32.exe" nocase wide ascii
        $cert    = "certutil" nocase wide ascii
        $bits    = "bitsadmin" nocase wide ascii
        $msiexec = "msiexec" nocase wide ascii
    condition:
        any of ($mshta, $wscript, $cscript, $regsvr, $rundll, $cert, $bits, $msiexec)
}

rule ReflectiveLoader_API_Names
{
    meta:
        description = "Win32 API names used in reflective loading and process hollowing"
        reference   = "MITRE T1055 - Process Injection"
        confidence  = 9
    strings:
        $a1 = "VirtualAllocEx" wide ascii
        $a2 = "WriteProcessMemory" wide ascii
        $a3 = "CreateRemoteThread" wide ascii
        $a4 = "NtUnmapViewOfSection" wide ascii
        $a5 = "SetWindowsHookEx" wide ascii
        $a6 = "NtCreateSection" wide ascii
        $a7 = "ZwCreateSection" wide ascii
        $a8 = "RtlCreateUserThread" wide ascii
    condition:
        any of ($a*)
}

rule Suspicious_Obfuscation_Base64
{
    meta:
        description = "Long base64 or hex sequences indicating embedded/obfuscated payload"
        reference   = "MITRE T1027 - Obfuscated Files or Information"
        confidence  = 6
    strings:
        $b64    = /[A-Za-z0-9\+\/]{100,}={0,3}/
        $hexstr = /[0-9A-Fa-f]{200,}/
    condition:
        any of ($b64, $hexstr)
}

rule Fileless_Registry_Persistence
{
    meta:
        description = "Registry run key strings used for fileless persistence"
        reference   = "MITRE T1112 - Modify Registry"
        confidence  = 7
    strings:
        $r1 = "CurrentVersion\\Run" nocase wide ascii
        $r2 = "CurrentVersion\\RunOnce" nocase wide ascii
        $r3 = "Winlogon\\Shell" nocase wide ascii
        $r4 = "Winlogon\\Userinit" nocase wide ascii
    condition:
        any of ($r*)
}

rule Fileless_CmdExec_Indicators
{
    meta:
        description = "Command execution patterns found in fileless attack memory"
        reference   = "MITRE T1059 - Command and Scripting Interpreter"
        confidence  = 7
    strings:
        $c1 = "cmd.exe /c" nocase wide ascii
        $c2 = "cmd /c" nocase wide ascii
        $c3 = "WScript.Shell" nocase wide ascii
        $c4 = "Shell.Application" nocase wide ascii
        $c5 = "Invoke-WebRequest" nocase wide ascii
        $c6 = "Net.WebClient" nocase wide ascii
        $c7 = "Start-Process" nocase wide ascii
    condition:
        any of ($c*)
}

/* Neutral baseline rule — never matches */
rule Baseline_Never_Match
{
    meta:
        description = "Neutral baseline"
    condition:
        false
}
