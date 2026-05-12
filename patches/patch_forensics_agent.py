"""Patch ForensicsAgent.tsx"""
import sys

TARGET = 'client/pages/ForensicsAgent.tsx'
with open(TARGET, 'rb') as f:
    content = f.read().decode('utf-8')

patches = []

# ── PATCH 1: Remove behaviorNotes state vars ──────────────────────────────────
OLD = (
    "  const behaviorNotes = forensicsState.extraContext;\r\n"
    "  const setBehaviorNotes = (v: string) => setForensicsState(s => ({ ...s, extraContext: v }));\r\n"
    "  const volPlugins = forensicsState.plugins || '';\r\n"
)
NEW = (
    "  const volPlugins = forensicsState.plugins || '';\r\n"
)
if OLD in content:
    content = content.replace(OLD, NEW, 1)
    print("PATCH 1 OK: removed behaviorNotes state")
else:
    print("PATCH 1 FAIL: behaviorNotes state block not found")
    sys.exit(1)

# ── PATCH 2: Clean up useEffect that set behaviorNotes ────────────────────────
OLD2 = (
    "    if (feature?.volatility_features && !behaviorNotes) {\r\n"
    "      const network = Array.isArray(feature.volatility_features.urls) ? feature.volatility_features.urls.slice(0, 3).join(', ') : '';\r\n"
    "      if (network) {\r\n"
    "        setBehaviorNotes(`Dump-backed indicators observed: ${network}`);\r\n"
    "      }\r\n"
    "    }\r\n"
    "  }, [selectedPid, processes, dumps, features, behaviorNotes]);\r\n"
)
NEW2 = (
    "  }, [selectedPid, processes, dumps, features]);\r\n"
)
if OLD2 in content:
    content = content.replace(OLD2, NEW2, 1)
    print("PATCH 2 OK: removed behaviorNotes useEffect body")
else:
    print("PATCH 2 FAIL: behaviorNotes useEffect not found")
    sys.exit(1)

# ── PATCH 3: Remove the Analyst Behavioral Notes textarea block ───────────────
OLD3 = (
    "                    <div>\r\n"
    "                      <Label className=\"text-[9px] text-slate-400 block mb-1\">Analyst Behavioral Notes</Label>\r\n"
    "                      <Textarea value={behaviorNotes} onChange={e => setBehaviorNotes(e.target.value)} className={`${editableInput} min-h-[50px]`} placeholder=\"e.g. Process spawned from Word macro...\" />\r\n"
    "                    </div>\r\n"
)
NEW3 = ""
if OLD3 in content:
    content = content.replace(OLD3, NEW3, 1)
    print("PATCH 3 OK: removed Analyst Behavioral Notes textarea")
else:
    print("PATCH 3 FAIL: Analyst Behavioral Notes block not found")
    sys.exit(1)

# ── PATCH 4: Fix RAM image error border color + exact canonical error message ─
OLD4 = (
    "                          volatilityCatalog.memory_source.ready\r\n"
    "                            ? 'border-emerald-500/30 bg-emerald-950/30 text-emerald-300'\r\n"
    "                            : 'border-amber-500/30 bg-amber-950/30 text-amber-300'\r\n"
    "                        }`}>\r\n"
    "                          {volatilityCatalog.memory_source.message}\r\n"
)
NEW4 = (
    "                          volatilityCatalog.memory_source.ready\r\n"
    "                            ? 'border-emerald-500/30 bg-emerald-950/30 text-emerald-300'\r\n"
    "                            : 'border-red-500/30 bg-red-950/30 text-red-300'\r\n"
    "                        }`}>\r\n"
    "                          {volatilityCatalog.memory_source.ready\r\n"
    "                            ? volatilityCatalog.memory_source.message\r\n"
    "                            : 'No full memory image is available. Place a RAM image in SpectraAnalysis\\\\MemoryImages to enable Volatility execution.'}\r\n"
)
if OLD4 in content:
    content = content.replace(OLD4, NEW4, 1)
    print("PATCH 4 OK: RAM image error message updated to exact canonical text")
else:
    print("PATCH 4 FAIL: RAM image message block not found")
    sys.exit(1)

with open(TARGET, 'wb') as f:
    f.write(content.encode('utf-8'))

print("\nForensicsAgent.tsx patched successfully.")
