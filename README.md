# SystemSec — Windows Fileless & Hybrid Malware Detection System

A modular, Python-based Windows endpoint inspection and detection system designed to catch **both fileless attacks (in-memory, LOLBins, script obfuscation, persistence)** and **file-based / hybrid threats (unsigned binaries, packed PEs, DLL sideloading, dropped payloads)**.

---

## Core Idea & Architecture

Traditional antivirus relies on static file hashes on disk, which fails against **fileless malware** that executes inside legitimate signed Windows tools (`powershell.exe`, `mshta.exe`, `rundll32.exe`, `wmic.exe`), injects directly into RAM, or hides payloads in the Registry/WMI.

**SystemSec** solves this by uniting two complementary engines into a single risk-scoring pipeline:

1. **Module A — Live Activity & Fileless Inspector *(Planned: Steps 3–4)*:**
   - **Process & Lineage Monitoring:** Tracks running processes, parent-child anomalies (e.g., `winword.exe -> cmd.exe -> powershell.exe`), and command-line obfuscation/entropy.
   - **Telemetry & Script Inspection:** Ingests Windows Event Logs / Sysmon (`Event ID 1, 3, 10, 12–14, 19–21`) and PowerShell Script Block Logs (`Event ID 4104`).
   - **Memory Inspection:** Uses Win32 APIs (`VirtualQueryEx`, `EnumProcessModules`) to detect unbacked executable memory (`MEM_PRIVATE` + `EXECUTE`) and `RWX` regions indicative of shellcode or reflective DLL injection.
   - **Persistence Auditing:** Checks Registry `Run` keys, Scheduled Tasks, and WMI event subscriptions.
2. **Module B — Windows File & Artifact Inspector *(Implemented: Step 1)*:**
   - Verifies Windows Authenticode embedded & catalog signatures (`wintrust.dll` / `crypt32.dll`).
   - Parses PE32 / PE32+ headers, section entropy, `RWX` sections, packer signatures, overlays, and sensitive API imports (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, etc.).
   - Inspects `.ps1`, `.vbs`, `.bat`, `.cmd`, `.js`, `.hta`, `.wsf` scripts for Base64 payloads, obfuscation characters, and LOLBin abuse.
   - Detects potential DLL sideloading (unsigned `.dll`s alongside validly signed `.exe`s) and scans all high-risk Windows directories in one pass.
3. **Correlation & ML Engine *(Planned: Steps 2 & 4)*:**
   - Feeds every running process's backing `.exe`/`.dll` through Module B while scoring process behavior, memory anomalies, and command-line features with an ML classifier + explainable rules.

```text
                ┌──────────────────────────────────────────────┐
                │            Windows Host System               │
                └──────────────┬────────────────┬──────────────┘
                               │                │
         ┌─────────────────────▼──┐          ┌──▼──────────────────────┐
         │  Module A (Live/RAM)   │          │  Module B (Disk/Files)  │
         │  - Process Lineage     │          │  - Authenticode Sig     │
         │  - Sysmon / ETW / 4104 │          │  - PE Headers & Entropy │
         │  - VirtualQueryEx RAM  │          │  - Script Obfuscation   │
         │  - Registry / WMI      │          │  - DLL Sideloading      │
         └─────────────────────┬──┘          └──┬──────────────────────┘
                               │                │
                               └───────┬────────┘
                                       ▼
                ┌──────────────────────────────────────────────┐
                │   Correlation, ML Scoring & Explainability   │
                │   (CLEAN / SUSPICIOUS / MALICIOUS + Score)   │
                └──────────────────────┬───────────────────────┘
                                       ▼
                ┌──────────────────────────────────────────────┐
                │     Rich Terminal UI & JSON Audit Reports    │
                └──────────────────────────────────────────────┘
```

---

## Full Proposed Project Directory Structure

Items marked **`[x]`** are implemented in the repository today; items marked **`[ ]`** represent the planned architecture for Steps 2–4.

```text
systemsec/
├── main.py                              # [x] Typer CLI entry point (inspect, scan, targets)
├── scan_all.py                          # [x] Unified one-command runner for all high-risk directories
├── pyproject.toml                       # [x] Project metadata & pytest configuration
├── requirements.txt                     # [x] Python dependencies
├── README.md                            # [x] Full project overview, architecture & roadmap
│
├── file_inspector/                      # Module B: Static File & Artifact Inspector
│   ├── __init__.py                      # [x]
│   ├── config.py                        # [x] High-risk Windows targets, extensions, API groups, thresholds
│   │
│   ├── core/
│   │   ├── __init__.py                  # [x]
│   │   ├── models.py                    # [x] ScanResult, PEInfo, ScriptInfo, Finding, Verdict dataclasses
│   │   ├── utils.py                     # [x] Shannon entropy, SHA-256 hashing, MZ magic detection
│   │   └── cache.py                     # [x] JSON scan cache keyed by path, size, and mtime
│   │
│   ├── analyzers/
│   │   ├── __init__.py                  # [x]
│   │   ├── signature.py                 # [x] Embedded & Windows Catalog signature verification (ctypes)
│   │   ├── pe_analyzer.py               # [x] Pure-Python PE32/PE32+ parser (sections, RWX, imports)
│   │   ├── script_analyzer.py           # [x] PowerShell/VBS/JS/Batch obfuscation & LOLBin indicator scan
│   │   ├── sideload_analyzer.py         # [x] Unsigned DLL next to signed EXE detector
│   │   └── yara_analyzer.py             # [ ] YARA rule matching integration (Step 2)
│   │
│   ├── discovery/
│   │   ├── __init__.py                  # [x]
│   │   ├── walker.py                    # [x] Multi-threaded os.scandir directory walker & deduplicator
│   │   └── watcher.py                   # [ ] Real-time filesystem watcher via watchdog (Step 2)
│   │
│   ├── detection/
│   │   ├── __init__.py                  # [x]
│   │   ├── scorer.py                    # [x] Context-aware heuristic risk scoring & explainability
│   │   ├── feature_builder.py           # [ ] Converts PE/script/telemetry data into ML vectors (Step 2)
│   │   └── model.py                     # [ ] Loads trained XGBoost / RandomForest classifiers (Step 2)
│   │
│   └── reporting/
│       ├── __init__.py                  # [x]
│       └── formatter.py                 # [x] Rich CLI tables, per-directory breakdown & JSON export
│
├── live_inspector/                      # [ ] Module A: Live Activity & Fileless Detection (Steps 3–4)
│   ├── __init__.py                      # [ ]
│   ├── process_monitor.py               # [ ] Running process enumeration, parent-child tree & cmdline NLP
│   ├── telemetry_reader.py              # [ ] Sysmon / Windows Security / PowerShell 4104 log ingestion
│   ├── memory_scanner.py                # [ ] VirtualQueryEx scanner for unbacked exec & RWX memory
│   └── persistence_scanner.py           # [ ] Registry Run keys, Scheduled Tasks & WMI consumer audit
│
├── correlation/                         # [ ] Unified Risk Correlation Engine (Step 4)
│   ├── __init__.py                      # [ ]
│   └── engine.py                        # [ ] Combines live process/memory anomalies with Module B file risk
│
├── training/                            # [ ] ML Dataset & Model Training Pipeline (Steps 2 & 4)
│   ├── train_file_model.py              # [ ] Train PE/script classifier
│   └── train_memory_model.py            # [ ] Train fileless/memory classifier (e.g., CIC-MalMem-2022)
│
├── rules/                               # [ ] Custom YARA & Sigma detection rules (Step 2+)
├── models/                              # [ ] Saved .joblib / .onnx ML models (Step 2+)
└── tests/
    └── test_inspector.py                # [x] Unit & integration tests for Module B
```

---

## Development Roadmap

- [x] **Step 1 — Static File & Artifact Inspector (`Module B`):** Directory walker, SHA-256 cache, Windows Authenticode embedded + catalog signature verification, pure-Python PE32/PE32+ analyzer, script obfuscation scanner, DLL sideloading detector, unified high-risk directory runner (`scan_all.py`), CLI & JSON reporting.
- [ ] **Step 2 — Real-Time Watcher & ML File Classifier:** `watchdog` live folder monitoring, YARA rule support, and `scikit-learn`/`XGBoost` file classification alongside explainable heuristics.
- [ ] **Step 3 — Live Process & Lineage Monitor (`Module A` Part 1):** Process creation tracking, parent-child tree anomaly scoring, command-line entropy/NLP inspection, and automatic backing-binary verification via `Module B`.
- [ ] **Step 4 — In-Memory & Persistence Inspection (`Module A` Part 2 + Correlation):** `VirtualQueryEx` scanning for unbacked executable/`RWX` memory pages, Registry/Scheduled Task/WMI persistence checks, and unified hybrid verdict scoring.

---

## Quick Start (Current Implemented Features)

### Installation
```powershell
pip install -r requirements.txt
```

### Usage
```powershell
# 1. Scan ALL high-risk Windows directories + Program Files at once (writes reports/high_risk_scan.json)
python scan_all.py

# 2. Scan ONLY user-writable/staging high-risk folders (AppData, LocalAppData, Temp, Downloads, ProgramData, Public, Startup)
python scan_all.py --high-risk-only

# 3. Fast demo scan capped at 25 files per target directory
python scan_all.py --max-per-dir 25

# 4. List target directories on this machine
python main.py targets

# 5. Deeply inspect a single executable, DLL, or script
python main.py inspect "C:\Windows\System32\notepad.exe"

# 6. Scan a custom directory via CLI
python main.py scan "C:\Program Files" --max-files 200 --json report.json

# 7. Run tests
pytest -v
```
