# How to run the evaluation

The work is split so the VM needs no internet. The VM records evidence. A normal PC sends it to the model later. Every configuration, model and repeat then judges the same saved evidence.

**Old results belong to the old code.** Prompts, checks and labels changed, so run every sample again. Never put old and new numbers in one table.

**Date to watch:** OpenAI lists 14 January 2027 as the shutdown date of `gpt-4o-mini` ([deprecations](https://developers.openai.com/api/docs/deprecations.md)). Judge with it before then.

## 1. Prepare

On both machines, clone the repository with git or unpack the release zip. Do not use GitHub's own "Download ZIP", because it records no code version. Then:

```
pip install -r requirements.txt
python tools/spectra_eval.py doctor
```

In the VM, as administrator, also check that a RAM image can be captured and read. It uses a harmless process and needs internet once for the Windows symbols:

```
python tests/try_ram.py C:/ram/memory.raw
```

Fix every `[MISSING]` line. In the VM, open the terminal as administrator, turn Defender off as you did before, and take a clean snapshot.

Copy `eval/manifest_template.csv` to `eval/manifest.csv` and fill in one row per sample. Columns that matter most:

| Column | Meaning |
|---|---|
| `sample_id` | One ID used everywhere, such as A04 |
| `launch_command` | The exact command that starts it. The runner starts it under Explorer with the rights of the desktop user, so its parent is not `python.exe`. A program that needs administrator rights must be started by hand and given with `--pid` |
| `file_path`, `sha256` | The file on disk. The runner refuses a file that does not match |
| `file_type`, `fileless_mechanism` | For the table in the paper |

Use neutral file and folder names. The runner refuses a path that holds the family name, a hash or words like "malware", because the model would read the answer.

`eval/benign_candidates.csv` has 38 proposed benign rows (C01 to C38). With your 12 that makes 50. **Nobody has run them yet.** Try each one by hand first, drop those that end before 30 seconds, and copy the good ones to your manifest. Fix the list before you look at any verdict.

## 2. Try one benign sample end to end

```
python tools/spectra_eval.py collect --manifest eval/manifest.csv --sample B01 --run 1 --network none --memory-image
```

Then do steps 4 to 6 for it. Only go on when the report looks right.

## 3. Collect in the VM

For each sample and each run number from 1 to 3 (5 is better):

1. Go back to the clean snapshot.
2. Run `collect`. Malware rows also need `--isolated-vm`.
3. Copy the folder `eval/runs/A04_run1` out of the VM.

`--network` must say what the VM really had: `none`, `simulated` (INetSim or FakeNet) or `live`.

`--memory-image` adds a file as large as the VM's RAM, so give the VM 4 GB. If disk space is short, use it for run 1 of each sample. Without it, injection and hollowing are read from the process dump, so do not use `--no-dump`. The paper must then say "process dump" and not "Volatility" for these two checks.

The runner picks the process to examine by a fixed rule: highest triage score in the process tree of the sample, then the earliest seen. A process that was created through WMI or injected into is not in that tree. If you start or attach by hand, use `--pid` and say so in the paper.

## 4. Analyse the RAM images on the connected PC

```
python tools/spectra_eval.py memory
```

Volatility downloads the Windows symbols here, which is why this step is not in the VM. The app stops a plugin after 30 seconds. This step allows 30 minutes, so its results do not fall back because of a slow disk. Do this before judging. The report refuses verdicts made from evidence that changed later.

## 5. Judge

```
set OPENAI_API_KEY=...
python tools/spectra_eval.py judge --provider openai --model gpt-4o-mini-2024-07-18 --repeats 5
```

Second model, on your own PC with [Ollama](https://docs.ollama.com/api/openai-compatibility.md):

```
python tools/spectra_eval.py judge --provider local --model llama3.1:8b --repeats 5 --workers 1
```

Failed calls are not saved. Run the same command again to fill the gaps.

## 6. Report

```
python tools/spectra_eval.py report
```

This writes `eval/runs/report.md` and `results.csv`.

## 7. Alert volume

On a normal PC, once idle and once in normal use:

```
python tools/spectra_eval.py alerts --minutes 60 --state idle --out eval/alerts_idle.json
python tools/spectra_eval.py alerts --minutes 60 --state busy --out eval/alerts_busy.json
```

It saves program names, no paths or command lines.

## What answers which review item

| Item | Answered by | Still yours to do |
|---|---|---|
| 1 Framing | `memory` step and the "Where the check results came from" table | Write only what that table supports |
| 2 Verdict breakdown, strict recall | Report: raw labels, lenient and strict tables | Run it |
| 3 Malware and benign tables | Report: "Samples" | Fill in the manifest |
| 4 Trivial baseline | Report: "Signed + trusted folder" | |
| 5 Network, "flagged", B12 | `--network`, flagged = score above 0, reasons under "got wrong" | |
| 6 Volatility failure | Real plugins in `custom plugins/`. Every result records its source and why it fell back | Explain the old runs honestly |
| 7 Confidence intervals | Report: Wilson intervals and exact McNemar test | Wording |
| 8 Label order, proxies, baseline | One exact-match function in `labels.py`, `"proxy": true`, `baselines.py` | Citation [3] |
| 9 Repeats | `--run` and `--repeats`, agreement table | Run it |
| 10 Bigger benign set | `eval/benign_candidates.csv` | Check and run them |
| 11 Ablation, Agent 1's choices | Report: seven configurations on the same evidence, choice table | Run it |
| 12 Full RAM images | `--memory-image` and `memory` | Run it |
| 13 Second model | `--provider local` or `anthropic` | Run it |
| 14 A04 | Report prints the model's reasons for each wrong sample | The old A04 needs its old JSON |
| 15, 16 Threats, privacy | [THREAT_MODEL.md](THREAT_MODEL.md), redaction, injection check | Paper text |
| 17 Latency | Report: "Latency in the VM". The pauses are gone | |
| 18 Gaps and tone | Not a code item | Paper text |
| 19 Public artifact | Prompts, runner and tests are in this repository | An anonymous copy without names. This repository, its README and the sidebar name you |
| 20 Snapshot, Windows build, cost | Report: "Setup", server-reported model name, tokens and cost | |
| 21 Alert volume | `alerts` | Run it for one hour |
| 22 Format | Not a code item | Paper text |

## The seven configurations

| Name | What decides |
|---|---|
| `trivial` | Signed and in a trusted folder means benign |
| `triage` | Score above 0 |
| `rules` | Any YARA hit in the process dump, or any rule-based indicator |
| `rules_features` | Weighted score. The weights were set by hand, never fitted. Memory features count only if a RAM image or process dump was analysed |
| `checks_only` | One HIGH finding, or MEDIUM findings from two checks. No model |
| `agent2_only` | All six checks, then Agent 2 |
| `full` | The two memory checks (code injection and hollowing) always run, Agent 1 picks among the others, then Agent 2 |

`full` does not rerun checks. Agent 1's choice filters the saved results.

The YARA rules match common Windows API names, so expect `rules` to flag many benign dumps. That is a finding about the baseline. Do not tune rules, weights or prompts on the test samples.
