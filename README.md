# SPECTRA

**Synthetic Process Examination and Code-injection Threat Recognition Architecture**

SPECTRA is a Windows desktop application for detecting fileless malware through live memory forensics and AI-driven analysis. It was developed as a Final Year Project by students of **FAST NUCES Islamabad, Batch 22**.

---

## Project Background

Fileless malware represents the most evasive category of modern threats. It executes entirely in memory, leaves no files on disk, and bypasses conventional signature-based antivirus tools. SPECTRA addresses this gap by combining Volatility3 memory forensics with a two-agent AI pipeline (powered by Claude and GPT-4o) to triage, analyze, and deliver verdicts on suspicious processes in real time.

The project is inspired by the Argus framework for automated memory forensics and extends it with a modern graphical interface, multi-LLM reasoning, MITRE ATT&CK mapping, and YARA-based pattern detection.

**Team**
- Zaid Ahmed
- Moaaz Nadeem

**Institution:** FAST National University of Computer and Emerging Sciences, Islamabad
**Program:** Bachelor of Science in Cyber Security
**Batch:** 2022 (Batch 22)

---

## What SPECTRA Does

- Monitors all running Windows processes in real time using psutil and WMI
- Takes memory dumps of selected processes using ProcDump
- Runs a suite of custom Volatility3 plugins against each dump to extract forensic indicators
- Sends plugin output to an AI DFIR agent (Claude Sonnet or GPT-4o fallback) for structured analysis
- Maps findings to the MITRE ATT&CK framework and produces a verdict: BENIGN, SUSPICIOUS, or FILELESS MALWARE CONFIRMED
- Displays everything in a frosted-glass desktop UI built with React and delivered through pywebview

---

## Tech Stack

| Layer | Technology |
|---|---|
| Desktop shell | pywebview 4.x (Chromium WebView2) |
| Backend | Python 3.12, Flask 3, Flask-SocketIO |
| Frontend | React 18, TypeScript 5, Vite 5 |
| Styling | Tailwind CSS 3, custom CSS (Apple glass theme) |
| Memory forensics | Volatility3 2.26, custom plugins |
| Process capture | ProcDump64, psutil, WMI |
| Malware patterns | YARA 4.5, pefile, capstone |
| AI agents | Anthropic Claude (primary), OpenAI GPT-4o (fallback) |
| Packaging | PyInstaller 6 (single-exe bundle) |

---

## Features

**Process Monitoring**
Live table of all running processes with PID, PPID, owner, executable path, CPU, and memory usage. Refreshes every 60 seconds automatically.

**Dump Collection**
Select any process from a searchable typeahead, capture its full memory dump with one click, and browse previously collected dumps in a card-based panel.

**DFIR Agent (Agent 1)**
Streams a structured forensic report: case summary, observed facts, suspicious indicators, and per-plugin output. Covers six plugin categories: parent-child relationships, execution path anomalies, registry persistence, code injection, process hollowing, and network activity.

**Verdict Engine (Agent 2)**
Produces a final verdict with confidence score, full IOC list, and MITRE ATT&CK technique mappings. Verdicts are saved as JSON to disk for later review.

**MITRE ATT&CK Mapping**
Automatically maps detected behaviors to ATT&CK tactics and techniques (e.g., T1055 Process Injection, T1547 Boot Autostart, T1071 Application Layer Protocol).

**YARA Detection**
Scans process memory for shellcode patterns, PE headers in unexpected regions, and known malware family signatures.

---

## Prerequisites

Before you install SPECTRA, make sure the following are available on your Windows machine.

- **Windows 10 or 11** (64-bit)
- **Python 3.12** -- https://python.org/downloads
- **Node.js 20 LTS** -- https://nodejs.org
- **Git** -- https://git-scm.com
- **ProcDump64** from Sysinternals -- place `procdump64.exe` somewhere on your PATH or in the project root
- **Volatility3** -- installed via pip (included in requirements.txt)
- An **Anthropic API key** and/or an **OpenAI API key**

---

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

### 5. Configure your API keys

Create a `.env` file in the project root:

```
OPENAI_API_KEY=your-openai-api-key-here
ANTHROPIC_API_KEY=your-anthropic-api-key-here
```

SPECTRA reads these at startup. If only one key is provided, it uses whichever AI provider is available.

### 6. Run in development mode

Open two terminals.

**Terminal 1 - backend:**
```bash
python desktop_app.py
```

**Terminal 2 - frontend (optional, for hot reload):**
```bash
npm run dev
```

The application window opens automatically via pywebview.

---

## Building the Standalone Executable

SPECTRA ships as a single `.exe` that bundles the Python backend and the compiled React frontend.

```bash
BUILD.bat
```

The output is placed in `dist/spectra.exe`. Run it directly with no Python or Node installation required on the target machine.

---

## Folder Structure

```
Spectra/
├── client/                    React + TypeScript frontend
│   ├── pages/                 All application pages (Dashboard, Monitoring, etc.)
│   ├── lib/                   Shared hooks and context (ScanContext, etc.)
│   └── global.css             Global styles and glass theme variables
├── server/                    Flask backend
│   ├── api_server.py          All REST and SSE endpoints
│   ├── config.py              Paths, ports, and environment variable loading
│   ├── spectra_engine.py      Core analysis orchestration
│   ├── volatility_executor.py Volatility3 subprocess wrapper
│   ├── dfir_triage.py         DFIR Agent 1 prompt and streaming logic
│   ├── mitre_detection.py     MITRE ATT&CK technique mapper
│   ├── detection_utils.py     YARA and pattern matching helpers
│   └── agents/                LLM agent wrappers (Claude, GPT-4o)
├── custom plugins/            Custom Volatility3 plugins
│   └── spectra_live.py        Live plugin bundle (parentchild, execpath, etc.)
├── Malwares/                  Demo malware simulators for testing
│   ├── FilelessSimulator_Poweliks.exe
│   └── ProcessHollowingSimulator.exe
├── SpectraAnalysis/           Runtime output directory (auto-created, not tracked by git)
│   ├── Processes/             Process snapshot JSONs
│   ├── Dumps/                 Memory dump files (.dmp)
│   ├── Results/               Verdict JSONs
│   └── MemoryImages/          Full memory images
├── desktop_app.py             Entry point: starts Flask and opens pywebview window
├── spectra.spec               PyInstaller spec file
├── BUILD.bat                  One-click build script
├── requirements.txt           Python dependencies
└── package.json               Node dependencies
```

---

## Usage Guide

### Step 1: Start SPECTRA

Run `python desktop_app.py` in development mode or `dist/spectra.exe` for the standalone build. The main window opens with the Dashboard.

### Step 2: Monitor processes

Click **Monitoring** in the sidebar. SPECTRA lists all running processes. Look for anything suspicious: unusual names, unknown paths, or processes masquerading as system executables.

### Step 3: Collect a memory dump

Click **Dumps Collected** in the sidebar. Type the name or PID of your target process in the search box, then click **Take Dump**. SPECTRA calls ProcDump64, stores the `.dmp` file in `SpectraAnalysis/Dumps/`, and adds it to the dump list.

### Step 4: Run DFIR analysis

Click **DFIR Agent** in the sidebar. Select your dump from the panel, then click **Memory Capture**. SPECTRA streams the forensic report plugin by plugin. When all six plugins finish, the full report is displayed.

### Step 5: Get a verdict

Click **Verdict Agent** in the sidebar. Select the same dump. SPECTRA sends the aggregated plugin output to the verdict AI and streams the final judgment, confidence score, IOC list, and MITRE ATT&CK mappings.

---

## Demo Malware Simulators

The `Malwares/` folder contains two educational .NET simulators that reproduce real fileless malware behaviors without causing any harm to the system.

**FilelessSimulator_Poweliks.exe** simulates Poweliks-style fileless persistence. It allocates a 64 KB RWX memory region filled with shellcode-shaped bytes, embeds YARA-triggering API name strings, writes registry Run key and COM CLSID hijack persistence entries, and spawns mshta.exe as an anomalous child process. All registry modifications are removed automatically on exit.

**ProcessHollowingSimulator.exe** simulates a process hollowing carrier masquerading as svchost.exe. It allocates two RWX regions (one with a fake MZ/PE header), embeds hollowing-specific strings, writes a Run key and IFEO Debugger backdoor, and beacons to localhost:4444 on a 5-second loop. All changes are cleaned up on exit.

To test SPECTRA end to end:
1. Run either simulator from the Malwares folder
2. Open SPECTRA and go to Monitoring to find the process
3. Dump it from the Dumps Collected page
4. Run DFIR Agent and then Verdict Agent on the dump
5. SPECTRA will detect RWX injection regions, registry persistence, anomalous parent-child relationships, and YARA matches, and will return a FILELESS MALWARE CONFIRMED verdict with full MITRE ATT&CK mapping

---

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `OPENAI_API_KEY` | Yes (if using GPT-4o) | OpenAI API key for the fallback LLM agent |
| `ANTHROPIC_API_KEY` | Yes (if using Claude) | Anthropic API key for the primary DFIR agent |
| `API_PORT` | No (default: 5001) | Port for the Flask backend |
| `VOLATILITY_PATH` | No (default: volatility3) | Path to the Volatility3 executable |
| `PROCDUMP_PATH` | No (default: procdump64.exe) | Path to ProcDump64 |

---

## Academic Context

SPECTRA was developed as a Bachelor of Science Final Year Project at FAST National University of Computer and Emerging Sciences (FAST NUCES), Islamabad.

The project addresses a real gap in endpoint security tooling: most open-source memory forensics tools require deep expertise and a manual workflow. SPECTRA automates the entire pipeline from process capture through AI-driven verdict, making advanced forensic analysis accessible to security analysts at any skill level.

The approach is grounded in academic research on fileless malware detection, process injection techniques (T1055), and the application of large language models to structured forensic reasoning.

---

## License

This project is released for academic and educational purposes. The demo malware simulators are non-destructive and self-cleaning. Do not use any part of this project against systems you do not own or have explicit permission to test.

---

## Acknowledgments

- The Volatility Foundation for Volatility3
- Sysinternals (Microsoft) for ProcDump
- MITRE ATT&CK for the threat intelligence framework
- Anthropic and OpenAI for the LLM APIs
- The FAST NUCES Islamabad faculty and supervisors who guided this project
