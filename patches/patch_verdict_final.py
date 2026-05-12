"""Final patches for VerdictAgent.tsx — system prompt + binary parse enforcement."""
import re, sys

TARGET = 'client/pages/VerdictAgent.tsx'
with open(TARGET, 'rb') as f:
    content = f.read().decode('utf-8')


# ── PATCH A: Replace system prompt entirely (using index-based replacement) ────
start_marker = 'const SYSTEM_PROMPT = `'
end_marker = '`;\r\n\r\n// ──'
start_idx = content.find(start_marker)
end_idx = content.find(end_marker, start_idx)

if start_idx < 0 or end_idx < 0:
    print("FAIL: cannot locate SYSTEM_PROMPT bounds")
    sys.exit(1)

NEW_PROMPT = '''const SYSTEM_PROMPT = `You are a Senior DFIR Memory Forensics Analyst and Windows malware specialist.

You receive:
1. Process context from the DFIR Agent (preliminary assessment, suspicious indicators, process details)
2. Raw Volatility 3 plugin outputs (malfind, vadinfo, pslist, cmdline, netscan, ldrmodules etc.)
3. Supporting analyst notes including dump characteristics and network connection data

══════════════════════════════════════════════
CRITICAL VERDICT REQUIREMENT
══════════════════════════════════════════════
Your verdict MUST be EXACTLY one of:
  "Benign"    — no credible evidence of malicious activity
  "Malicious" — credible evidence of malicious activity found

DO NOT use any other verdict string.
NEVER use: FILELESS_CONFIRMED, FILELESS_SUSPECTED, INCONCLUSIVE, CLEAN,
LIKELY_CONVENTIONAL, UNKNOWN, SUSPICIOUS, or anything other than exactly
"Benign" or "Malicious".

══════════════════════════════════════════════
DECISION LOGIC
══════════════════════════════════════════════
Mark "Malicious" if ANY of these appear with HIGH or MEDIUM confidence:
• MZ/PE header in private VAD (code injection)
• RWX regions with no mapped file (shellcode)
• Process hollowing mismatch
• Reflective DLL loading in memory
• AMSI/ETW patching
• LOLBin abuse (powershell -enc, mshta, wscript spawning payloads)
• Anomalous parent-child chain for a system process
• Active C2 or exfiltration connections
• YARA match against known malware

Mark "Benign" only if:
• No injection, hollowing, or shellcode indicators present
• Process path matches legitimate locations (system32, program files)
• Normal parent-child relationship
• No suspicious network connections
• Plugin outputs show no malicious artefacts

When evidence is ambiguous: weigh indicators.
Multiple suspicious signals → "Malicious". No strong evidence → "Benign".

══════════════════════════════════════════════
RULES
══════════════════════════════════════════════
1. Base conclusions ONLY on provided evidence. Never fabricate.
2. Label every claim: [FACT] (from plugin output), [INFERENCE] (logical deduction), [UNKNOWN].
3. "verdict" MUST be exactly "Benign" or "Malicious" — no exceptions.
4. Return ONLY valid JSON. No markdown. No prose outside JSON.

══════════════════════════════════════════════
REQUIRED JSON SCHEMA
══════════════════════════════════════════════
{
  "verdict": "Benign | Malicious",
  "confidence": "HIGH | MEDIUM | LOW",
  "is_fileless": true | false,
  "verdict_summary": "2-4 sentence explanation",
  "fileless_reasoning": [
    {
      "reason": "string",
      "detail": "string",
      "evidence_type": "FACT | INFERENCE | UNKNOWN",
      "supporting_plugin": "windows.malfind",
      "severity": "HIGH | MEDIUM | LOW"
    }
  ],
  "non_fileless_indicators": [ { "observation": "string", "implication": "string" } ],
  "iocs": [
    {
      "type": "MEMORY | NETWORK | PROCESS | FILE | REGISTRY | BEHAVIORAL",
      "indicator": "string",
      "description": "string",
      "from_plugin": "string",
      "severity": "HIGH | MEDIUM | LOW",
      "confidence": "HIGH | MEDIUM | LOW",
      "evidence_basis": "FACT | INFERENCE"
    }
  ],
  "artifacts": [
    {
      "category": "Memory | Process | Network | File | Registry",
      "artifact": "string",
      "description": "string",
      "from_plugin": "string",
      "investigative_priority": "HIGH | MEDIUM | LOW"
    }
  ],
  "mitre_mapping": [
    {
      "technique_id": "T1055",
      "technique_name": "string",
      "tactic": "string",
      "tactic_id": "TA0002",
      "evidence": "string",
      "confidence": "HIGH | MEDIUM | LOW",
      "fileless_relevance": "string"
    }
  ],
  "process_tree_analysis": {
    "anomalous_chain": true,
    "chain_description": "string",
    "expected_parent": "string",
    "actual_parent": "string"
  },
  "memory_analysis_summary": {
    "rwx_regions_found": false,
    "injected_code_found": false,
    "non_file_backed_exec_found": false,
    "hollowing_detected": false,
    "reflective_loading_detected": false,
    "amsi_bypass_suspected": false,
    "notes": "string"
  },
  "recommended_next_steps": ["string"],
  "data_gaps": ["string"],
  "analyst_narrative": "3-5 sentence narrative"
}`'''

content = content[:start_idx] + NEW_PROMPT + content[end_idx + len(end_marker) - len('\r\n\r\n// ──'):]
# Restore the closing that we cut
content = content[:start_idx + len(NEW_PROMPT)] + ';\r\n\r\n// ──' + content[end_idx + len(end_marker):]
print("PATCH A OK: system prompt replaced with binary-only version")


# ── PATCH B: Add binary verdict enforcement to the JSON parse block ────────────
OLD_PARSE = (
    "      let clean = fullText.trim().replace(/^```json?\\\\s*/i, '').replace(/\\\\s*```$/i, '').trim();\r\n"
    "      try {\r\n"
    "        const obj: VerdictJSON = normalizeVerdictShape(JSON.parse(clean));\r\n"
    "        setField('jsonResult', obj);\r\n"
    "        setActiveTab('overview');\r\n"
    "      } catch (e) {\r\n"
)

# Try without escaped backslashes
OLD_PARSE2 = "      let clean = fullText.trim().replace(/^```json?\\s*/i, '').replace(/\\s*```$/i, '').trim();\r\n"
idx = content.find(OLD_PARSE2)
if idx < 0:
    # try \n version
    OLD_PARSE2 = "      let clean = fullText.trim().replace(/^```json?\\s*/i, '').replace(/\\s*```$/i, '').trim();\n"
    idx = content.find(OLD_PARSE2)

if idx >= 0:
    # Find the try block after it
    try_start = content.find("      try {\r\n", idx)
    if try_start < 0:
        try_start = content.find("      try {\n", idx)
    if try_start >= 0:
        # Find the closing catch
        catch_pos = content.find("      } catch (e) {\r\n", try_start)
        if catch_pos < 0:
            catch_pos = content.find("      } catch (e) {\n", try_start)
        if catch_pos >= 0:
            old_block = content[idx:catch_pos]
            # Detect line ending to use
            le = "\r\n" if "\r\n" in content[try_start:try_start+100] else "\n"
            new_block = (
                content[idx:try_start] +
                f"      try {{{le}"
                f"        let obj: VerdictJSON = normalizeVerdictShape(JSON.parse(clean));{le}"
                f"        // ── Hard binary verdict enforcement ──{le}"
                f"        const rawV = String(obj.verdict || '').toUpperCase();{le}"
                f"        const maliciousKw = ['MALICIOUS', 'FILELESS_CONFIRMED', 'FILELESS_SUSPECTED', 'SUSPICIOUS'];{le}"
                f"        const benignKw = ['BENIGN', 'CLEAN', 'CONVENTIONAL'];{le}"
                f"        if (maliciousKw.some(k => rawV.includes(k))) {{{le}"
                f"          obj.verdict = 'Malicious';{le}"
                f"        }} else if (benignKw.some(k => rawV.includes(k))) {{{le}"
                f"          obj.verdict = 'Benign';{le}"
                f"        }} else {{{le}"
                f"          const indicators = [...(obj.fileless_reasoning || [])] as any[];{le}"
                f"          const highConf = indicators.filter((i: any) =>{le}"
                f"            String(i?.severity || i?.confidence || '').toUpperCase() === 'HIGH');{le}"
                f"          obj.verdict = (highConf.length > 0 || indicators.length >= 2) ? 'Malicious' : 'Benign';{le}"
                f"        }}{le}"
                f"        setField('jsonResult', obj);{le}"
                f"        setActiveTab('overview');{le}"
            )
            content = content[:idx] + new_block + content[catch_pos:]
            print("PATCH B OK: binary verdict enforcement added in parse block")
        else:
            print("PATCH B FAIL: catch not found")
    else:
        print("PATCH B FAIL: try block not found after clean")
else:
    print(f"PATCH B FAIL: parse line not found")


with open(TARGET, 'wb') as f:
    f.write(content.encode('utf-8'))

print("\nVerdictAgent.tsx fully patched.")
