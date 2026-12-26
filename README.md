# SPECTRA

A Windows desktop application for triage of possible fileless malware. SPECTRA records process and host metadata, runs six forensic checks, and asks two LLM agents for a verdict. With a full RAM image, the checks run as Volatility 3 plugins. Without one, they read the live system and say so. Developed as a Final Year Project at FAST NUCES Islamabad.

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
3. **Acquisition.** ProcDump writes a process dump, which is hashed. WinPmem can capture full RAM (administrator).
4. **Agent 1** reads metadata only and chooses which checks to run.
5. **Checks** run on the RAM image, or on the live system as a fallback. Each result records its source.
6. **Agent 2** answers `MALICIOUS`, `SUSPICIOUS`, `INCONCLUSIVE` or `BENIGN`, with evidence and MITRE ATT&CK techniques.
7. The whole case is saved as JSON: evidence, both replies, the model that answered, tokens, cost and time per step.

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what is sent to the model and what SPECTRA cannot see, and [docs/EVALUATION.md](docs/EVALUATION.md) for how to measure it.

## Live Demo Features

| Feature | Description |
|---------|-------------|
| Process Monitoring | Live table of every running process (PID, PPID, owner, path, CPU, memory) refreshed every 60 seconds |
| Memory Dump Capture | Searchable typeahead — pick any process and capture a full memory dump with one click via ProcDump64 |
| DFIR Agent | Agent 1's assessment, the checks it chose, and the output of each check with its source |
| Verdict Engine | Verdict, confidence, IOC list, ATT&CK techniques, attack stage, model, cost and timing, saved as JSON |
| Model choice | OpenAI, Anthropic, or a local model through Ollama or another OpenAI-compatible server |

## Tech Stack

**Desktop Shell**

- pywebview 4.x (Chromium WebView2)
- PyInstaller 6 (single-exe bundle)

**Backend**

- Python 3.12
- Flask 3 + Flask-SocketIO
- Volatility3 2.26 with custom plugins
- ProcDump64, psutil, WMI
- YARA 4.5, pefile, capstone

**AI Agents**

- OpenAI (`gpt-4o-mini` by default), Anthropic, or a local OpenAI-compatible server

**Frontend**

- React 18 + TypeScript 5 + Vite 5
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
│   ├── api_server.py             # All REST and SSE endpoints
│   ├── config.py                 # Paths, ports, env loading
│   ├── spectra_engine.py         # Core analysis orchestration
│   ├── volatility_executor.py    # Volatility3 subprocess wrapper
│   ├── pipeline/                 # Triage, evidence, checks, prompts, verdict labels, baselines, statistics
│   ├── mitre_detection.py        # MITRE ATT&CK technique mapper
│   ├── detection_utils.py        # YARA and pattern matching helpers
│   └── agents/                   # LLM client (OpenAI, Anthropic, local)
│
├── custom plugins/               # Custom Volatility3 plugins
│   ├── spectra_rules.py          # Decision rules shared by both ways of running a check
│   ├── spectra_live.py           # Live fallback for the six checks
│   └── spectra_*.py              # The six Volatility 3 plugins
│
├── tools/spectra_eval.py         # Evaluation runner
├── eval/                         # Sample lists
├── docs/                         # Evaluation guide, threat model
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
├── BUILD.bat                     # One-click build script
├── requirements.txt
├── package.json
└── README.md
```

## Detection Capabilities

| Check | With a full RAM image | Live fallback |
|---|---|---|
| Parent-child | Parent compared with the one Windows would use | Same |
| Execution path | System names in the wrong folder, programs in user-writable folders | Same |
| Registry persistence | Autorun and debugger keys from the hives in memory | Live registry, also per-user COM keys |
| Code injection | Private writable and executable memory, PE headers inside it | **Proxy:** suspicious command lines only |
| Process hollowing | Claimed image compared with the image mapped in memory | **Proxy:** whether the program file exists |
| Network activity | Sockets in memory, including closed ones | Open sockets |

Volatility cannot read ProcDump files. It needs a full image, captured while the process runs.

## Prerequisites

- Windows 10 or 11 (64-bit)
- Python 3.12 — https://python.org/downloads
- Node.js 20 LTS — https://nodejs.org
- Git — https://git-scm.com
- Administrator rights for RAM capture (ProcDump and WinPmem are included)
- Volatility3 — installed via pip (included in `requirements.txt`)
- An OpenAI or Anthropic API key, or a local model server

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/zaidxahmed-cyber/Spectra.git
cd Spectra
```

### 2. Create a Python virtual environment

```bash
python -m venv .venv
.venv\Scripts\activate
```

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 4. Install Node dependencies

```bash
npm install
```

### 5. Choose a model

Open the DFIR page and set the provider, model and key there, or copy `.env.example` to `.env` and fill it in. Never commit `.env`.

For a local model, install Ollama, pull a model, choose **Local** and enter its name. Evidence then stays on your computer.

Keys: [OpenAI](https://platform.openai.com/api-keys), [Anthropic](https://console.anthropic.com/).

## Running the Project

You need two terminals running simultaneously in development mode.

### Terminal 1 — Start the Backend

```bash
python desktop_app.py
```

You should see:

```
INFO — Flask backend running on http://127.0.0.1:5001
INFO — pywebview window opened
```

### Terminal 2 — Frontend (optional, for hot reload)

```bash
npm run dev
```

The pywebview window opens automatically. For end users, the standalone `.exe` build below combines both into a single executable.

## Building the Standalone Executable

SPECTRA ships as a single `.exe` that bundles the Python backend and compiled React frontend. From the project root:

```bash
BUILD.bat
```

The output is placed in `dist/spectra.exe`. Run it directly — no Python or Node installation required on the target machine.

## Usage Guide

### Step 1 — Start SPECTRA

Launch `python desktop_app.py` in development, or run `dist/spectra.exe` for the standalone build. The main window opens with the Dashboard.

### Step 2 — Monitor processes

Click **Monitoring** in the sidebar. SPECTRA lists all running processes. Look for suspicious entries: unusual names, unknown paths, or processes masquerading as system executables.

### Step 3 — Collect a memory dump

Click **Dumps Collected** in the sidebar. Type the name or PID of your target in the search box, then click **Take Dump**. SPECTRA invokes ProcDump64, stores the `.dmp` file in `SpectraAnalysis/Dumps/`, and adds it to the dump list.

### Step 4 — Run the DFIR agent

Click **DFIR Agent** and select the process. For real memory checks, click **Capture Memory** first and wait for it to finish. Then click **Run Forensic Triage**.

### Step 5 — Read the verdict

Click **Open Verdict Agent**. The page shows the verdict, how it was made, and where the JSON was saved (`SpectraAnalysis/Results/`).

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
2. Open SPECTRA and go to **Monitoring** to find the process
3. Dump it from the **Dumps Collected** page
4. Run **DFIR Agent** and then **Verdict Agent** on the dump
5. Read the verdict. The model decides it, so it can differ between runs. The memory regions are only visible with a full RAM image

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` | For that provider | API key |
| `SPECTRA_LLM_PROVIDER` | No | `openai`, `anthropic` or `local` |
| `SPECTRA_LLM_MODEL` | For `local` | Model name |
| `SPECTRA_LLM_BASE_URL` | No | Address of a local server |
| `SPECTRA_SYMBOLS`, `SPECTRA_VOL_OFFLINE=1` | No | Volatility symbol folder, and no downloads |
| `API_PORT` | No (default: `5001`) | Port for the Flask backend |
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
