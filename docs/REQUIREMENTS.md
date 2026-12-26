# State of each requirement in the FYP report

Where the FYP report and the research paper disagree, the code follows the paper. The last section lists those places.

All tests run on Linux and, through GitHub Actions (`.github/workflows/windows.yml`), on Windows Server 2022. "Windows" marks tests that use the real Windows function.

## Functional requirements

| ID | State | Where | Tested |
|---|---|---|---|
| FR-1.1 list processes with all fields | Done | `server/monitor.py` | Windows |
| FR-1.2 classify each process | Done. The bands are benign, unknown, suspicious, potentially malicious | `server/pipeline/triage.py` | Yes |
| FR-1.3 signatures protect trusted programs | Done. Signed and in a trusted folder never goes above "unknown" | `triage.py`, `evidence.py` | Windows |
| FR-1.4 dump a process, with path, size, SHA-256 | Done with ProcDump, `MiniDumpWriteDump` or `comsvcs.dll`. Magnet RAM Capture cannot dump one process, it takes all RAM | `server/acquisition.py` | Windows, each of the three |
| FR-1.5 start and stop the scan | Done. Nothing restarts it after a stop | `monitor.py`, Process Monitor page | Yes |
| FR-1.6 live counts on the dashboard | Done | Dashboard page | Yes |
| FR-2.1 send metadata and dump details to the agent | Done, with user names and secrets hidden | `server/pipeline/judge.py` | Yes, with a fake model |
| FR-2.2 structured JSON from the agent | Done | `judge.py`, `prompts.py` | Yes, with a fake model |
| FR-2.3 run only the recommended plugins, streamed | Done. All six run if the agent names none that exist | `api_server.py` | Yes, with a fake model |
| FR-2.4 30-second limit, then live fallback | Done | `server/pipeline/checks.py` | Yes |
| FR-2.5 verdict, confidence, risk score, summary, steps | Done | `judge.py`, Verdict page | Yes, with a fake model |
| FR-2.6 export the report | Done as HTML next to the JSON | `server/case_report.py` | Yes |
| FR-2.7 key encrypted with DPAPI | Done for OpenAI and Anthropic. Without DPAPI the key is refused | `server/keystore.py` | Windows |

## Non-functional requirements

| ID | State |
|---|---|
| NFR-REL-1 eight hours without a crash | **Not measured.** Leave the app open for eight hours once and note the result |
| NFR-REL-2 fall back when a plugin fails | Done and tested. The record says why it fell back |
| NFR-REL-3 failure chance under 5% | **Not measured.** It needs many shifts of use, so the report cannot claim it |
| NFR-USE-1 first triage within ten minutes | **Not measured.** It needs a test with real people |
| NFR-USE-2 stream plugin results | Done |
| NFR-USE-3 clear errors | Done. Each error says the cause and the next step |
| NFR-PERF-1 process list within 5 seconds | Done, tested on Windows |
| NFR-PERF-2 fallback within 30 + 5 seconds | Done for the limit. On a 2 GB image the network plugin took 49 seconds on the test machine, so it falls back in the app. The evaluation runner allows longer |
| NFR-PERF-3 assessment within 15 seconds | **Not measured** with a real model. Each saved case records the time |
| NFR-SEC-1 key encrypted at rest | Done, tested on Windows. A key in `.env` is plain text |
| NFR-SEC-2 HTTPS to the provider | Done by the official OpenAI and Anthropic libraries. A local model uses HTTP on this computer |
| NFR-SEC-3 no dump content to the model | Done. Hex dumps and disassembly are removed too |

## Test cases

| ID | Automated test | Difference from the report |
|---|---|---|
| TC-001 | `test_rules.py` | |
| TC-002 | `test_rules.py` | The score is on the paper's 0 to 100 scale, not "at least 4" |
| TC-003 | `test_rules.py` | |
| TC-004 | `test_model_input.py` | Uses a real SPECTRA plugin name. `spectra_pslist` never existed |
| TC-005 | `test_keystore.py`, `test_windows.py` | |
| TC-006 | `test_monitor.py`, `test_api.py` | |
| TC-007 | `test_api.py` | |
| TC-008 | `test_api.py` | With a fake model. A real one still needs a run with a key |

## Not tested anywhere yet

A real language model, real malware, and the proposed benign commands in `eval/benign_candidates.csv`. The memory plugins were tested on RAM images of clean Windows 10 and Windows XP.

## RAM capture does not work on every machine

On GitHub's Windows Server 2022 machine the included WinPmem 2.0.1 loads its driver, then stops with exit code 1 and an empty file. All three of its read methods do the same. The cause is not known. That machine has virtualization-based security switched on. SPECTRA reports the failure and uses the live checks.

Before the evaluation, start the VM's terminal as administrator and run `python tests/try_ram.py C:/ram/memory.raw`. It uses a harmless process. If it does not end with "All checks read the RAM image", solve that first, because the paper's memory claims depend on it.

## Out of date in the FYP report

| The report says | The code and the paper say |
|---|---|
| Claude Haiku 4.5 only | `gpt-4o-mini` by default. Claude or a local model can be chosen in the app |
| Magnet RAM Capture | ProcDump, `MiniDumpWriteDump`, `comsvcs.dll` for a process. WinPmem for full RAM, Magnet only if WinPmem is missing |
| Points +3, +2, +1 with bands from 0 to 7 | 35, 30 and 35 points with bands at 15, 40 and 70 |
| MITRE ATT&CK mapping and a local model are future work | Both are built |
| Volatility reads the process dump | It cannot. It needs a full RAM image |
| `argus_output/dumps` | `SpectraAnalysis/Dumps` |
| Old library versions | See `requirements.txt` |
