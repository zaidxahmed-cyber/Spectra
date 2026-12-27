# SPECTRA

A Windows desktop application for triage of possible fileless malware. SPECTRA records process and host metadata, runs six forensic checks, and asks two LLM agents for a verdict. Injection and hollowing are read from the real memory of the process. With a full RAM image, all six checks run as Volatility 3 plugins. Developed as a Final Year Project at FAST NUCES Islamabad.

## Table of Contents

- [Project Overview](#project-overview)
- [Live Demo Features](#live-demo-features)
- [Tech Stack](#tech-stack)
- [Folder Structure](#folder-structure)
- [Detection Capabilities](#detection-capabilities)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Running the Project](#running-the-project)
- [Building the Standalone Executable](#building-the-standalone-executable)
- [Usage Guide](#usage-guide)
- [Demo Malware Simulators](#demo-malware-simulators)
- [Environment Variables](#environment-variables)
- [Academic Context](#academic-context)
- [License](#license)
- [Acknowledgments](#acknowledgments)
- [Team](#team)

## Project Overview

1. **Monitoring.** `psutil` and WMI list processes as they start.
2. **Triage.** Three yes/no criteria give a score from 0 to 100. A process is flagged when the score is above 0.
3. **Acquisition.** ProcDump writes a full dump of the process, which is hashed. The triage takes one by itself if there is none. The WinPmem driver can capture full RAM (administrator).
4. **Agent 1** reads metadata only and chooses which checks to run.
5. **Checks** run on the RAM image if there is one. Otherwise injection and hollowing read the process dump, and the other four read the live system. Each result records its source.
6. **Agent 2** answers `MALICIOUS`, `SUSPICIOUS`, `INCONCLUSIVE` or `BENIGN`, with evidence and MITRE ATT&CK techniques.
7. The whole case is saved as JSON: evidence, both replies, the model that answered, tokens, cost and time per step.

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what is sent to the model and what SPECTRA cannot see, and [docs/EVALUATION.md](docs/EVALUATION.md) for how to measure it, and [docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) for the state of each requirement in the FYP report.

## Live Demo Features

| Feature | Description |
|---------|-------------|
| Process Monitoring | Live table of every running process (PID, PPID, owner, path, CPU, memory) with risk score, risk band and signature. Updated every 3 seconds. Start and stop at any time |
| Memory Dump Capture | Searchable typeahead — pick any process and dump it with one click. Tries ProcDump, then `MiniDumpWriteDump`, then `comsvcs.dll` |
| DFIR Agent | Agent 1's assessment, the checks it chose, and the output of each check with its source |
| Verdict Engine | Verdict, risk score, confidence, IOC list, ATT&CK techniques, attack stage, model, cost and timing. Saved as JSON, exported as an HTML report |
| Model choice | OpenAI, Anthropic, or a local model through Ollama or another OpenAI-compatible server |

## Tech Stack

**Desktop Shell**

- pywebview 6 (Chromium WebView2)
- PyInstaller 6 (single-exe bundle)

**Backend**

- Python 3.12
- Flask 3 + Flask-SocketIO
- Volatility3 2.26 with custom plugins
- ProcDump64, psutil, WMI
- YARA 4.5, pefile, capstone (evaluation baselines)

**AI Agents**

- OpenAI (`gpt-4o-mini` by default), Anthropic, or a local OpenAI-compatible server

**Frontend**

- React 18 + TypeScript 5 + Vite 7
- Tailwind CSS 3 + custom glass theme

## Folder Structure

```
Spectra/
├── client/                       # React + TypeScript frontend
│   ├── pages/                    # Dashboard, Monitoring, Dumps, DFIR, Verdict
│   ├── lib/                      # Shared hooks and context (ScanContext, etc.)
│   └── global.css                # Glass theme variables
│
├── server/                       # Flask backend
│   ├── api_server.py             # All REST, SSE and socket endpoints
│   ├── monitor.py                # Process list and triage of new processes
│   ├── acquisition.py            # Process dumps and RAM capture
│   ├── keystore.py               # API keys, encrypted with Windows DPAPI
│   ├── case_report.py            # HTML report
│   ├── config.py                 # Paths, ports, env loading
│   ├── pipeline/                 # Triage, evidence, checks, prompts, verdict labels, baselines, statistics
│   ├── knowledge/                # ATT&CK techniques and attack stages
│   └── agents/client.py          # LLM client (OpenAI, Anthropic, local)
│
├── custom plugins/               # Custom Volatility3 plugins
│   ├── spectra_rules.py          # Decision rules shared by both ways of running a check
│   ├── spectra_live.py           # Live fallback for the six checks
│   └── spectra_*.py              # The six Volatility 3 plugins
│
├── tools/spectra_eval.py         # Evaluation runner
├── eval/                         # Sample lists
├── tools/make_release.py         # Zip that runs without git
├── docs/                         # Evaluation guide, threat model, requirements
├── tests/                        # Python tests
│
├── Malwares/                     # Demo malware simulators (non-destructive)
│   ├── FilelessSimulator_Poweliks.exe
│   └── ProcessHollowingSimulator.exe
│
├── SpectraAnalysis/              # Runtime output (auto-created, gitignored)
│   ├── Processes/                # Process snapshot JSONs
│   ├── Dumps/                    # Memory dump files (.dmp)
│   ├── Results/                  # Verdict JSONs
│   └── MemoryImages/             # Full memory images
│
├── desktop_app.py                # Entry point: starts Flask, opens pywebview
├── spectra.spec                  # PyInstaller spec
├── START.bat                     # Installs on the first start, then opens SPECTRA
├── BUILD.bat                     # Builds spectra.exe
├── requirements.txt
├── package.json
└── README.md
```

## Detection Capabilities

| Check | With a full RAM image (Volatility 3) | Without one |
|---|---|---|
| Parent-child | Parent compared with the one Windows would use | Same |
| Execution path | System names in the wrong folder, programs in user-writable folders | Same |
| Registry persistence | Autorun and debugger keys from the hives in memory | Live registry, also per-user COM keys |
| Code injection | Private writable and executable memory, PE headers and shellcode inside it | **Process dump:** the same, plus threads started in such memory, and AMSI, ETW or other library code overwritten in memory |
| Process hollowing | Claimed image compared with the image mapped in memory | **Process dump:** what is mapped at the image base, and the code in memory compared with the program file |
| Network activity | Sockets in memory, including closed ones | Open sockets |

Volatility cannot read ProcDump files, so SPECTRA reads them itself (`server/pipeline/minidump.py`, `dump_checks.py`). If a process cannot be dumped, as with protected Windows processes, injection and hollowing fall back to stand-ins: suspicious command lines, and whether the program file exists. The page shows them as LIVE PROXY.

## Prerequisites

- Windows 10 or 11 (64-bit)
- Python 3.12 from https://www.python.org/downloads/ (keep the `py` launcher ticked)
- Node.js 20.19 or newer from https://nodejs.org, only for a git clone. The release zip holds the built pages
- Administrator rights for RAM images. WinPmem and ProcDump are included
- An OpenAI or Anthropic API key, or a local model server

## Installation

Clone the repository or unpack the zip, then double-click `START.bat`. The first start installs everything into `.venv` and takes a few minutes. Later starts open the window at once.

To dump processes of other users, right-click `START.bat` and choose **Run as administrator**.

By hand it is:

```bash
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
npm install
npm run build
python desktop_app.py
```

### Choose a model

Open the DFIR page and set the provider, model and key there, or copy `.env.example` to `.env` and fill it in. Never commit `.env`. A key saved in the app is encrypted with Windows DPAPI, so only your Windows user can read it.

For a local model, install Ollama, pull a model, choose **Local** and enter its name. Evidence then stays on your computer.

Keys: [OpenAI](https://platform.openai.com/api-keys), [Anthropic](https://console.anthropic.com/).

## Running the Project

Double-click `START.bat`, or run `python desktop_app.py`. That starts the server and opens the window.

To work on the pages, also run `npm run dev` and open http://localhost:8080. It reloads on every change and uses the same server.

## Building the Standalone Executable

SPECTRA ships as a single `.exe` that bundles the Python backend and compiled React frontend. From the project root:

```bash
BUILD.bat
```

The output is placed in `dist/spectra.exe`. Run it directly — no Python or Node installation required on the target machine.

## Usage Guide

### Step 1: Start SPECTRA

Run `START.bat` or `dist/spectra.exe`. The Dashboard shows how many processes run, how many are flagged and how many dumps exist. The scan starts by itself.

### Step 2: Watch processes

Open **Process Monitor**. The highest risk is on top. Hover over a score to see which criteria are met. **Stop Scan** ends all collection until you press **Start Scan**. **Auto-dump suspicious** dumps each process rated suspicious or higher, once per program name.

### Step 3: Dump a process

Open **Memory Dumps**, type a name or PID and click **Take Dump**. The file goes to `SpectraAnalysis/Dumps/` with its size and SHA-256.

### Step 4: Run the DFIR agent

Open **DFIR Agent** and select the process. Click **Run Forensic Triage**. SPECTRA dumps the process, reads its memory and runs the checks. Agent 1's picks come first and are marked. Code injection and hollowing always run. Untick **Run all six checks** to run only those two and Agent 1's picks, as the evaluation does. **Capture RAM** is optional: it takes the whole RAM for Volatility, needs administrator rights and as much free disk space as you have RAM.

### Step 5: Read the verdict

Click **Open Verdict Agent**. The page shows the verdict, the risk score and how it was made. **Export report** writes an HTML report next to the JSON in `SpectraAnalysis/Results/`.

## Tests

```bash
pip install -r requirements.txt
python -m pytest tests
npm test
npm run typecheck
```

## Demo Malware Simulators

The `Malwares/` folder contains two educational .NET simulators that reproduce real fileless malware behaviors safely. All registry modifications are removed automatically on exit, and no payload is executed.

### FilelessSimulator_Poweliks.exe

Simulates Poweliks-style fileless persistence:

- Allocates a 64 KB RWX memory region filled with shellcode-shaped bytes
- Embeds YARA-triggering API name strings
- Writes registry Run key and COM CLSID hijack persistence entries
- Spawns `mshta.exe` as an anomalous child process

### ProcessHollowingSimulator.exe

Simulates a process hollowing carrier masquerading as `svchost.exe`:

- Allocates two RWX regions (one with a fake MZ/PE header)
- Embeds hollowing-specific strings
- Writes a Run key and IFEO Debugger backdoor
- Beacons to `localhost:4444` on a 5-second loop

### End-to-end test

1. Run either simulator from the `Malwares/` folder
2. Open SPECTRA and go to **Process Monitor** to find the process
3. Dump it from the **Memory Dumps** page
4. Run **DFIR Agent** and then **Verdict Agent** on the dump
5. Read the verdict. The model decides it, so it can differ between runs. The code injection check should name the memory regions

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | For that provider | API key |
| `SPECTRA_LLM_PROVIDER` | No | `openai`, `anthropic` or `local` |
| `SPECTRA_LLM_MODEL` | For `local` | Model name |
| `SPECTRA_LLM_BASE_URL` | No | Address of a local server |
| `SPECTRA_SYMBOLS`, `SPECTRA_VOL_OFFLINE=1` | No | Volatility symbol folder, and no downloads |
| `API_PORT` | No (default: `5001`) | Port for the Flask backend |
| `SPECTRA_VOL_TIMEOUT` | No (default: `30`) | Seconds before a plugin is stopped and the live check runs |
| `SPECTRA_DATA` | No | Another folder for dumps, images and results |
| `VOL3_PATH` | No | Another Volatility 3 command |
| `PROCDUMP_PATH` | No (default: `tools/procdump.exe`) | Path to ProcDump |

## Academic Context

SPECTRA was developed as a Bachelor of Science Final Year Project at **FAST National University of Computer and Emerging Sciences (FAST NUCES), Islamabad**.

The project addresses a real gap in endpoint security tooling: most open-source memory forensics tools require deep expertise and a manual workflow. SPECTRA automates the steps from process capture to a verdict that an analyst can check.

The approach is grounded in academic research on fileless malware detection, process injection techniques (T1055), and the application of large language models to structured forensic reasoning. The architecture is inspired by the Argus framework for automated memory forensics and adds a graphical interface, two LLM agents and MITRE ATT&CK mapping.

## License

This project is released for academic and educational purposes. The demo malware simulators are non-destructive and self-cleaning. **Do not use any part of this project against systems you do not own or have explicit permission to test.**

## Acknowledgments

- The Volatility Foundation for Volatility3
- Sysinternals (Microsoft) for ProcDump
- MITRE ATT&CK for the threat intelligence framework
- Anthropic and OpenAI for the LLM APIs
- The FAST NUCES Islamabad faculty and supervisors who guided this project

## Team

**Zaid Ahmed** — Email: zaidahmed78654@gmail.com
**Moaaz Nadeem** — Email: muhammadmoaaz000@gmail.com

**Institution:** FAST National University of Computer and Emerging Sciences, Islamabad
**Program:** Bachelor of Science in Cyber Security
**Batch:** 2022
