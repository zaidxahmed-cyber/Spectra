"""Patch VerdictAgent.tsx and ForensicsAgent.tsx with the remaining binary-verdict and cleanup fixes."""

# ── VerdictAgent.tsx ──────────────────────────────────────────────────────────
VERDICT_FILE = 'client/pages/VerdictAgent.tsx'

with open(VERDICT_FILE, 'rb') as f:
    raw = f.read()

content = raw.decode('utf-8')

# Patch: Replace the try/catch JSON parse block to add binary normalization
OLD_PARSE = (
    "        const obj: VerdictJSON = normalizeVerdictShape(JSON.parse(clean));\n"
    "        setField('jsonResult', obj);\n"
    "        setActiveTab('overview');"
)

NEW_PARSE = (
    "        const raw: VerdictJSON = normalizeVerdictShape(JSON.parse(clean));\n"
    "        // Enforce hard binary verdict: only 'Malicious' or 'Benign'\n"
    "        const vUp = String(raw.verdict || '').toUpperCase();\n"
    "        const isMal = vUp === 'MALICIOUS' || vUp.includes('MALICIOUS') ||\n"
    "          vUp.includes('FILELESS') || vUp.includes('SUSPECTED') || vUp.includes('SUSPICIOUS');\n"
    "        const isBen = vUp === 'BENIGN' || vUp.includes('BENIGN') ||\n"
    "          vUp.includes('CLEAN') || vUp.includes('CONVENTIONAL');\n"
    "        raw.verdict = isMal ? 'Malicious' : isBen ? 'Benign' : 'Malicious';\n"
    "        setField('jsonResult', raw);\n"
    "        setActiveTab('overview');"
)

if OLD_PARSE in content:
    content = content.replace(OLD_PARSE, NEW_PARSE, 1)
    print("VerdictAgent: JSON parse binary normalization applied")
else:
    print("VerdictAgent: JSON parse block NOT FOUND — checking for CRLF variant")
    OLD_PARSE_CRLF = OLD_PARSE.replace('\n', '\r\n')
    if OLD_PARSE_CRLF in content:
        content = content.replace(OLD_PARSE_CRLF, NEW_PARSE.replace('\n', '\r\n'), 1)
        print("VerdictAgent: JSON parse binary normalization applied (CRLF)")
    else:
        print("VerdictAgent: Still not found — skipping this patch")

with open(VERDICT_FILE, 'wb') as f:
    f.write(content.encode('utf-8'))

print("VerdictAgent.tsx patched.")

# ── ForensicsAgent.tsx ────────────────────────────────────────────────────────
AGENT_FILE = 'client/pages/ForensicsAgent.tsx'

with open(AGENT_FILE, 'rb') as f:
    raw2 = f.read()

content2 = raw2.decode('utf-8')

# Check for any remaining behaviorNotes references and remove them
if 'behaviorNotes' in content2:
    lines = content2.split('\n')
    cleaned = []
    for line in lines:
        # Skip lines that reference the removed variables
        if 'behaviorNotes' in line or 'setBehaviorNotes' in line:
            print(f"  Skipping line with behaviorNotes: {line.strip()[:80]}")
            continue
        cleaned.append(line)
    content2 = '\n'.join(cleaned)
    print("ForensicsAgent: removed remaining behaviorNotes references")
else:
    print("ForensicsAgent: no behaviorNotes references found (clean)")

with open(AGENT_FILE, 'wb') as f:
    f.write(content2.encode('utf-8'))

print("ForensicsAgent.tsx patched.")
print("\nAll remaining patches complete.")
