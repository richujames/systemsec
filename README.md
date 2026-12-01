# Windows File & Artifact Inspector (Step 1)

Step 1 of a modular Windows **Fileless & Hybrid Malware Detection** project.

## What Step 1 Implements
- **Target Discovery (`file_inspector/discovery/walker.py`):** Scans Windows directories (`Program Files`, `Program Files (x86)`, `ProgramData`, `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%`, `Downloads`, or any custom path) with graceful handling of protected OS folders and a SHA-256/mtime scan cache.
- **Windows Authenticode Signature Verification (`file_inspector/analyzers/signature.py`):** Verifies both embedded signatures and Windows Catalog signatures directly via `wintrust.dll` / `crypt32.dll` (`ctypes`).
- **PE32 / PE32+ Header & Import Analysis (`file_inspector/analyzers/pe_analyzer.py`):** Pure-Python parser extracting architecture, section entropy, `RWX` sections, packer section names, overlays, and sensitive API imports (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, etc.).
- **Script Artifact Inspection (`file_inspector/analyzers/script_analyzer.py`):** Inspects `.ps1`, `.vbs`, `.bat`, `.cmd`, `.js`, `.hta`, `.wsf` for Base64 payloads, entropy, obfuscation characters, and LOLBin indicators (`-EncodedCommand`, `IEX`, `DownloadString`, `WScript.Shell`, etc.).
- **DLL Sideloading Check (`file_inspector/analyzers/sideload_analyzer.py`):** Flags unsigned `.dll` files residing in the same folder as a validly signed `.exe`.
- **Explainable Risk Scoring (`file_inspector/detection/scorer.py`):** Produces a `0–100` risk score, `CLEAN` / `SUSPICIOUS` / `MALICIOUS` verdict, and itemized rule findings.

## Quick Usage
```powershell
# Scan ALL high-risk Windows directories + Program Files at once (writes reports/high_risk_scan.json)
python scan_all.py

# Scan only user-writable high-risk directories (AppData, LocalAppData, Temp, Downloads, ProgramData, Public, Startup)
python scan_all.py --high-risk-only

# Show default Windows scan directories
python main.py targets

# Inspect a single executable or script
python main.py inspect "C:\Windows\System32\notepad.exe"

# Scan specific directories or default targets via CLI
python main.py scan "C:\Program Files" --max-files 200 --json report.json
python main.py scan --high-risk-only --workers 4 --json high_risk.json

# Run unit tests
pytest
```
