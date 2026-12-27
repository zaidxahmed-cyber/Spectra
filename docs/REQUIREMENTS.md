# State of each requirement in the FYP report

Where the FYP report and the research paper disagree, the code follows the paper. The last section lists those places.

All tests run on Linux and, through GitHub Actions (`.github/workflows/windows.yml`), on Windows Server 2022. "Windows" marks tests that use the real Windows function.

## Functional requirements

| ID | State | Where | Tested |
|---|---|---|---|
| FR-1.1 list processes with all fields | Done | `server/monitor.py` | Windows |
| FR-1.2 classify each process | Done. The bands are benign, unknown, suspicious, potentially malicious | `server/pipeline/triage.py` | Yes |
| FR-1.3 signatures protect trusted programs | Done. Every row of the list gets its signature, checked on Windows. Signed and in a trusted folder never goes above "unknown" | `triage.py`, `evidence.py` | Windows |
| FR-1.4 dump a process, with path, size, SHA-256 | Done with ProcDump, `MiniDumpWriteDump` or `comsvcs.dll`. Magnet RAM Capture cannot dump one process, it takes all RAM | `server/acquisition.py` | Windows, each of the three |
| FR-1.5 start and stop the scan | Done. Nothing restarts it after a stop | `monitor.py`, Process Monitor page | Yes |
| FR-1.6 live counts on the dashboard | Done | Dashboard page | Yes |
| FR-2.1 send metadata and dump details to the agent | Done, with user names and secrets hidden | `server/pipeline/judge.py` | Yes, with a fake model |
| FR-2.2 structured JSON from the agent | Done | `judge.py`, `prompts.py` | Yes, with a fake model |
| FR-2.3 run only the recommended plugins, streamed | Done, with one change: code injection and hollowing run for every process, also when the agent does not recommend them, because it cannot see injected code in the metadata. The saved case says when they were added. The app runs all six unless the box for it is unticked. The evaluation runner runs the two memory checks and the recommended ones. All six run if the agent names none that exist | `api_server.py` | Yes, with a fake model |
| FR-2.4 30-second limit, then live fallback | Done. Injection and hollowing read the process dump before they fall back to the live system | `server/pipeline/checks.py` | Yes |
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
| NFR-PERF-3 assessment within 15 seconds | Seen once: 9.7 seconds for Agent 1 with gpt-4o-mini on the team's PC. More runs are needed. Each saved case records the time |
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
| TC-008 | `test_api.py` | With a fake model. The team ran it once with gpt-4o-mini. For harmless programs see below |

## Memory checks on real Windows

`tests/test_windows_memory.py` puts a paused, harmless program (Ping, PowerShell) into the state that an attack leaves behind, dumps it and reads the dump. Nothing harmful runs.

| State | Result |
|---|---|
| Unchanged Ping, 32-bit Ping, PowerShell | No alarm |
| Data in writable and executable memory | Injection, MEDIUM |
| Start of common shellcode, a whole second program, or a thread start in private memory | Injection, HIGH |
| `AmsiScanBuffer` overwritten in PowerShell | Injection, HIGH |
| 2 KB of the program's own code overwritten | Hollowing, HIGH |
| Image base points to private memory | Hollowing, HIGH |

`tests/try_ram.py` captures the full RAM of the Windows machine, and Volatility runs all six checks and three standard plugins on it. It also finds a second program that was placed in the memory of Ping.

`tests/benign_survey.py` runs the checks on ordinary programs, admin commands and everything else that is running, and prints each false alarm.

Result on Windows Server 2022, commit `aaff621`:

| | |
|---|---|
| Processes examined | 166, of which 24 were started for the test (PowerShell in 9 ways, Notepad, VBScript, an HTML application, browsers, Python, Node.js, Java and others) |
| False alarms of the injection and hollowing checks | 1, MEDIUM, in `RuntimeBroker.exe` |
| Processes with a MEDIUM alarm of any check | 16. Ten are Firefox, because Windows starts it at logon. No HIGH alarm |
| Called malicious by the six checks alone, without a model | 0 |
| Flagged by the paper's triage score | 19 |
| Not examined | 34. Protected Windows processes cannot be dumped, and some programs had ended |
| Slowest check | 2.0 seconds |

After this run the autorun rule was changed: a program installed in Program Files now gives LOW, unless it is a script host.

These are laboratory states. They show that the checks work, not how much real malware they catch.

## Verdicts of a real model on harmless programs

`tests/collect_cases.py` saves the evidence of ordinary programs and of paused harmless programs in attacked states on Windows. `gpt-4o-mini` judged them on 26 December 2026.

| | Old prompts (first set) | New prompts (second set) |
|---|---|---|
| Ordinary programs called BENIGN, all six checks | 10 of 24 | 20 of 25 |
| Ordinary programs called BENIGN, only Agent 1's checks | 10 of 24 | 21 of 25 |
| Altered programs called MALICIOUS, all six checks | 0 of 9, all 9 SUSPICIOUS | 10 of 10 |
| Altered programs called BENIGN, only Agent 1's checks | 4 of 9 | 1 of 10 |

- All other verdicts were SUSPICIOUS, which the lenient rule of the paper counts as malicious.
- The new prompts were written with half of the first set. On the other half, 11 of 12 ordinary programs were BENIGN and 4 of 4 altered ones were caught, with all six checks.
- The second set was collected again, but mostly with the same programs. It is not an independent test.
- Still called SUSPICIOUS: a renamed tool in a Temp folder, an HTA file and a VBS file in Temp, and sometimes PowerShell with a C# class or an encoded command.
- The one miss came from Agent 1, which did not choose the two memory checks. They have run for every process since then. This table was not measured again. The model does not always give the same answer, so repeat each run.
- These numbers are for development. They are not results for the paper.

## RAM capture

WinPmem 2.0.1's own program stops with an empty file on Windows Server 2022, and Volatility does not find the page table of that system by itself. SPECTRA therefore loads WinPmem's signed driver and reads the RAM with its own code (`server/pmem.py`), and tells Volatility the page table address (`custom plugins/spectra_pagetable.py`). On the test machine 43 MB of 16 GB could not be read, which are zeros in the image. The network plugin took 38 and 61 seconds in two runs there, longer than the app's 30-second limit, so the app shows the live connections instead.

Core isolation (Memory integrity) in Windows Security or an antivirus can block the driver. SPECTRA then says so and reads the process dump. Check the VM before the evaluation with `python tests/try_ram.py C:/ram/memory.raw` as administrator.

## Not tested anywhere yet

Real malware, and the proposed benign commands in `eval/benign_candidates.csv`.

## Out of date in the FYP report

| The report says | The code and the paper say |
|---|---|
| Claude Haiku 4.5 only | `gpt-4o-mini` by default. Claude or a local model can be chosen in the app |
| Only recommended plugins run (also in the paper) | The two memory checks always run, plus the ones Agent 1 recommends |
| Magnet RAM Capture | ProcDump, `MiniDumpWriteDump`, `comsvcs.dll` for a process. WinPmem for full RAM, Magnet only if WinPmem is missing |
| Points +3, +2, +1 with bands from 0 to 7 | 35, 30 and 35 points with bands at 15, 40 and 70 |
| MITRE ATT&CK mapping and a local model are future work | Both are built |
| Volatility reads the process dump | It cannot. SPECTRA reads the dump itself for injection and hollowing. Volatility needs a full RAM image |
| `argus_output/dumps` | `SpectraAnalysis/Dumps` |
| Old library versions | See `requirements.txt` |
