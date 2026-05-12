"""Patch VerdictAgent.tsx — enforce hard binary Benign/Malicious verdict."""
import sys, re

TARGET = 'client/pages/VerdictAgent.tsx'
with open(TARGET, 'rb') as f:
    content = f.read().decode('utf-8')


# ── PATCH 1: Replace system prompt with binary-only enforcement ───────────────
NEW_SYS_PROMPT = r'''const SYSTEM_PROMPT = `You are a Senior DFIR Memory Forensics Analyst specialising in fileless malware detection on Windows systems.

You receive:
1. Process context from the DFIR Agent (preliminary assessment, suspicious indicators, process details, parent-child chain, command line)
2. Raw output from Volatility 3 plugins that were executed on the memory image
3. Supporting analyst context including dump characteristics and network connections

════════════════════════════════════════════════════════════════
CRITICAL VERDICT REQUIREMENT — READ CAREFULLY
════════════════════════════════════════════════════════════════
You MUST produce EXACTLY ONE of these two verdicts and nothing else:

  "Benign"    — the process shows no credible evidence of malicious activity
  "Malicious" — the process shows credible evidence of malicious activity

NO OTHER VERDICT VALUES ARE PERMITTED.
Do NOT use: FILELESS_CONFIRMED, FILELESS_SUSPECTED, INCONCLUSIVE, CLEAN,
LIKELY_CONVENTIONAL, UNKNOWN, SUSPICIOUS, or any other string.
The "verdict" field MUST be exactly the string "Benign" or "Malicious".

════════════════════════════════════════════════════════════════
CLASSIFICATION GUIDANCE
════════════════════════════════════════════════════════════════
Mark as "Malicious" if ANY of these are present with HIGH or MEDIUM confidence:
• MZ/PE header in private VAD region (injection)
• RWX memory regions with no mapped file (shellcode)
• Process hollowing mismatch detected
• Reflective DLL loading in memory
• AMSI/ETW patching
• LOLBin abuse (powershell -enc, mshta, wscript, cscript spawning payloads)
• Unusual parent spawning a system process
• Active C2/exfiltration connections detected
• YARA rule match against known malware families

Mark as "Benign" only if:
• No injection, hollowing, or shellcode indicators
• Process path matches known legitimate locations
• Normal parent-child chain
• No suspicious network connections
• Plugin outputs show no malicious artefacts

If evidence is ambiguous: resolve using the weight of indicators.
Multi-factor suspicious evidence → "Malicious".
No strong evidence → "Benign".

════════════════════════════════════════════════════════════════
RULES
════════════════════════════════════════════════════════════════
1. Base conclusions ONLY on provided plugin outputs and context. Never fabricate.
2. Label every claim: [FACT] (from plugin output), [INFERENCE] (logical deduction), [UNKNOWN].
3. "verdict" field MUST be exactly "Benign" or "Malicious" — no exceptions.
4. Return ONLY valid JSON. No markdown. No prose outside JSON.

════════════════════════════════════════════════════════════════
REQUIRED JSON OUTPUT SCHEMA
════════════════════════════════════════════════════════════════
{
  "verdict": "Benign | Malicious",
  "confidence": "HIGH | MEDIUM | LOW",
  "is_malicious": true | false,
  "verdict_summary": "2-4 sentence explanation of the verdict",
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
}`;'''

# Replace old system prompt (entire const SYSTEM_PROMPT = `...`; block)
prompt_pattern = re.compile(
    r'const SYSTEM_PROMPT = `.*?`;\s*\n',
    re.DOTALL
)
if prompt_pattern.search(content):
    content = prompt_pattern.sub(NEW_SYS_PROMPT + '\r\n', content, count=1)
    print("PATCH 1 OK: system prompt replaced with binary-verdict version")
else:
    print("PATCH 1 FAIL: SYSTEM_PROMPT not found")
    sys.exit(1)


# ── PATCH 2: Update threatStyles to handle Benign/Malicious ──────────────────
OLD_STYLES = (
    "function threatStyles(v?: string) {\r\n"
    "  if (!v) return { label: '? INCONCLUSIVE', bg: 'bg-slate-800/20', border: 'border-slate-500/50', text: 'text-slate-400', color: '#94a3b8' };\r\n"
    "  const up = v.toUpperCase();\r\n"
    "  if (up.includes('FILELESS_CONFIRMED')) return { label: '☠ FILELESS MALWARE', bg: 'bg-red-900/10', border: 'border-red-600/50', text: 'text-red-500', color: '#f87171' };\r\n"
    "  if (up.includes('FILELESS_SUSPECTED')) return { label: '⚡ SUSPICIOUS', bg: 'bg-amber-900/10', border: 'border-amber-500/50', text: 'text-amber-500', color: '#fbbf24' };\r\n"
    "  if (up.includes('CLEAN') || up.includes('CONVENTIONAL')) return { label: '✓ CLEAN / CONVENTIONAL', bg: 'bg-emerald-900/10', border: 'border-emerald-500/50', text: 'text-emerald-500', color: '#34d399' };\r\n"
    "  return { label: `? INCONCLUSIVE`, bg: 'bg-purple-900/10', border: 'border-purple-500/50', text: 'text-purple-400', color: '#c084fc' };\r\n"
    "}\r\n"
)
NEW_STYLES = (
    "function threatStyles(v?: string) {\r\n"
    "  if (!v) return { label: '— AWAITING VERDICT', bg: 'bg-slate-800/20', border: 'border-slate-500/50', text: 'text-slate-400', color: '#94a3b8' };\r\n"
    "  const up = v.toUpperCase();\r\n"
    "  // Hard binary: Malicious or Benign only\r\n"
    "  if (up === 'MALICIOUS' || up.includes('MALICIOUS') || up.includes('FILELESS_CONFIRMED') || up.includes('FILELESS_SUSPECTED')) {\r\n"
    "    return { label: '☠ MALICIOUS', bg: 'bg-red-900/10', border: 'border-red-600/50', text: 'text-red-500', color: '#f87171' };\r\n"
    "  }\r\n"
    "  if (up === 'BENIGN' || up.includes('BENIGN') || up.includes('CLEAN') || up.includes('CONVENTIONAL')) {\r\n"
    "    return { label: '✓ BENIGN', bg: 'bg-emerald-900/10', border: 'border-emerald-500/50', text: 'text-emerald-500', color: '#34d399' };\r\n"
    "  }\r\n"
    "  // Fallback — should not reach here with binary enforcement, but treat unknown as Malicious\r\n"
    "  return { label: '☠ MALICIOUS', bg: 'bg-red-900/10', border: 'border-red-600/50', text: 'text-red-500', color: '#f87171' };\r\n"
    "}\r\n"
)
if OLD_STYLES in content:
    content = content.replace(OLD_STYLES, NEW_STYLES, 1)
    print("PATCH 2 OK: threatStyles updated for Benign/Malicious binary")
else:
    print("PATCH 2 FAIL: threatStyles not found")
    sys.exit(1)


# ── PATCH 3: Post-process parsed verdict JSON to enforce binary ───────────────
OLD_PARSE = (
    "      let clean = fullText.trim().replace(/^```json?\\s*/i, '').replace(/\\s*```$/i, '').trim();\r\n"
    "      try {\r\n"
    "        const obj: VerdictJSON = normalizeVerdictShape(JSON.parse(clean));\r\n"
    "        setField('jsonResult', obj);\r\n"
    "        setActiveTab('overview');\r\n"
    "      } catch (e) {\r\n"
    "        throw new Error(\"Agent returned non-JSON response. Check Raw Report tab for details.\");\r\n"
    "      }\r\n"
)
NEW_PARSE = (
    "      let clean = fullText.trim().replace(/^```json?\\s*/i, '').replace(/\\s*```$/i, '').trim();\r\n"
    "      try {\r\n"
    "        let obj: VerdictJSON = normalizeVerdictShape(JSON.parse(clean));\r\n"
    "        // ── Hard binary verdict enforcement ──\r\n"
    "        const rawV = String(obj.verdict || '').toUpperCase();\r\n"
    "        const maliciousKeywords = ['MALICIOUS', 'FILELESS_CONFIRMED', 'FILELESS_SUSPECTED', 'SUSPICIOUS'];\r\n"
    "        const benignKeywords = ['BENIGN', 'CLEAN', 'CONVENTIONAL'];\r\n"
    "        if (maliciousKeywords.some(k => rawV.includes(k))) {\r\n"
    "          obj.verdict = 'Malicious';\r\n"
    "        } else if (benignKeywords.some(k => rawV.includes(k))) {\r\n"
    "          obj.verdict = 'Benign';\r\n"
    "        } else {\r\n"
    "          // Resolve INCONCLUSIVE via indicator count\r\n"
    "          const indicators = (obj.fileless_reasoning || []) as any[];\r\n"
    "          const highConf = indicators.filter((i: any) =>\r\n"
    "            String(i?.severity || i?.confidence || '').toUpperCase() === 'HIGH');\r\n"
    "          obj.verdict = (highConf.length > 0 || indicators.length >= 2) ? 'Malicious' : 'Benign';\r\n"
    "        }\r\n"
    "        obj.is_malicious = obj.verdict === 'Malicious';\r\n"
    "        setField('jsonResult', obj);\r\n"
    "        setActiveTab('overview');\r\n"
    "      } catch (e) {\r\n"
    "        throw new Error(\"Agent returned non-JSON response. Check Raw Report tab for details.\");\r\n"
    "      }\r\n"
)
if OLD_PARSE in content:
    content = content.replace(OLD_PARSE, NEW_PARSE, 1)
    print("PATCH 3 OK: binary verdict enforcement added to parse block")
else:
    print("PATCH 3 FAIL: verdict parse block not found")
    sys.exit(1)


# ── PATCH 4: Update verdict display banner to show Benign/Malicious cleanly ───
OLD_BANNER = (
    "                           {jsonResult.verdict?.replace(/_/g, ' ') || 'UNKNOWN'} — {jsonResult.confidence || 'LOW'} CONFIDENCE\r\n"
)
NEW_BANNER = (
    "                           {jsonResult.verdict || 'UNKNOWN'} — {jsonResult.confidence || 'LOW'} CONFIDENCE\r\n"
)
if OLD_BANNER in content:
    content = content.replace(OLD_BANNER, NEW_BANNER, 1)
    print("PATCH 4 OK: verdict banner simplified")
else:
    print("PATCH 4 SKIP: verdict banner already correct or not found")


# ── PATCH 5: Update the VerdictJSON interface to add binary fields ─────────────
OLD_IFACE = (
    "interface VerdictJSON {\r\n"
    "  verdict?: string;\r\n"
    "  confidence?: string;\r\n"
    "  is_fileless?: boolean;\r\n"
)
NEW_IFACE = (
    "interface VerdictJSON {\r\n"
    "  verdict?: string;         // 'Benign' | 'Malicious' — enforced binary\r\n"
    "  confidence?: string;\r\n"
    "  is_malicious?: boolean;   // true if Malicious\r\n"
    "  is_fileless?: boolean;\r\n"
)
if OLD_IFACE in content:
    content = content.replace(OLD_IFACE, NEW_IFACE, 1)
    print("PATCH 5 OK: VerdictJSON interface updated with binary fields")
else:
    print("PATCH 5 SKIP: interface already updated or not found")


with open(TARGET, 'wb') as f:
    f.write(content.encode('utf-8'))

print("\nVerdictAgent.tsx patched successfully.")
