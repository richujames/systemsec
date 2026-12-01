"""Configuration, target paths, extensions, and scoring thresholds."""

from __future__ import annotations

import os
from pathlib import Path

PE_EXTENSIONS: frozenset[str] = frozenset({".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx"})

SCRIPT_EXTENSIONS: frozenset[str] = frozenset(
    {".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".bat", ".cmd", ".hta", ".wsf"}
)

TARGET_EXTENSIONS: frozenset[str] = PE_EXTENSIONS | SCRIPT_EXTENSIONS

# Maximum file size read into memory for full static analysis (50 MB)
MAX_SCAN_FILE_BYTES: int = 50 * 1024 * 1024

# Directory names skipped during broad system scans to avoid OS noise/loops
DEFAULT_SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        "winsxs",
        "$recycle.bin",
        "system volume information",
        "__pycache__",
        ".git",
        "node_modules",
    }
)

# Risk score thresholds (0 - 100)
SUSPICIOUS_THRESHOLD: int = 30
MALICIOUS_THRESHOLD: int = 65

# High-entropy threshold (Shannon entropy out of 8.0)
HIGH_ENTROPY_THRESHOLD: float = 7.0

# High-risk user-writable directory fragments (lowercased)
HIGH_RISK_PATH_MARKERS: tuple[str, ...] = (
    "\\appdata\\local\\temp",
    "\\appdata\\roaming",
    "\\appdata\\local",
    "\\downloads",
    "\\programdata",
    "\\users\\public",
)

PROGRAM_FILES_MARKERS: tuple[str, ...] = (
    "\\program files\\",
    "\\program files (x86)\\",
)

# Curated Windows APIs commonly abused by droppers, loaders, and injectors
SUSPICIOUS_API_GROUPS: dict[str, frozenset[str]] = {
    "injection_memory": frozenset(
        {
            "VirtualAllocEx",
            "VirtualProtectEx",
            "WriteProcessMemory",
            "ReadProcessMemory",
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "NtCreateThreadEx",
            "NtAllocateVirtualMemory",
            "NtWriteVirtualMemory",
            "NtProtectVirtualMemory",
            "NtUnmapViewOfSection",
            "ZwUnmapViewOfSection",
            "QueueUserAPC",
            "NtQueueApcThread",
            "SetThreadContext",
            "ResumeThread",
        }
    ),
    "execution_network": frozenset(
        {
            "WinExec",
            "ShellExecuteA",
            "ShellExecuteW",
            "ShellExecuteExA",
            "ShellExecuteExW",
            "URLDownloadToFileA",
            "URLDownloadToFileW",
            "InternetOpenA",
            "InternetOpenW",
            "InternetOpenUrlA",
            "InternetOpenUrlW",
            "HttpOpenRequestA",
            "HttpOpenRequestW",
            "WinHttpOpen",
        }
    ),
    "evasion_credential": frozenset(
        {
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "MiniDumpWriteDump",
            "AdjustTokenPrivileges",
            "LsaEnumerateLogonSessions",
        }
    ),
}

SUSPICIOUS_SECTION_NAMES: frozenset[str] = frozenset(
    {"upx0", "upx1", "upx2", ".aspack", ".adata", ".nsp0", ".nsp1", ".petite", ".themida", ".vmp0", ".vmp1"}
)


def get_high_risk_directories() -> list[Path]:
    """Return existing user-writable and staging Windows directories most abused by malware."""
    candidates: list[str | None] = [
        os.environ.get("APPDATA"),
        os.environ.get("LOCALAPPDATA"),
        os.environ.get("TEMP"),
        os.environ.get("TMP"),
        str(Path.home() / "Downloads"),
        os.environ.get("ProgramData"),
        str(Path(os.environ.get("SystemDrive", "C:")) / "Users" / "Public"),
        str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Temp"),
        str(
            Path(os.environ.get("APPDATA", ""))
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "Startup"
        )
        if os.environ.get("APPDATA")
        else None,
    ]
    return _dedupe_existing_dirs(candidates)


def get_default_scan_targets() -> list[Path]:
    """Return all high-risk directories plus Program Files directories."""
    candidates: list[str | None] = [
        *(str(p) for p in get_high_risk_directories()),
        os.environ.get("ProgramFiles"),
        os.environ.get("ProgramFiles(x86)"),
    ]
    return _dedupe_existing_dirs(candidates)


def _dedupe_existing_dirs(candidates: list[str | None]) -> list[Path]:
    seen: set[Path] = set()
    targets: list[Path] = []
    for raw in candidates:
        if not raw:
            continue
        try:
            resolved = Path(raw).resolve()
            if resolved.exists() and resolved.is_dir() and resolved not in seen:
                seen.add(resolved)
                targets.append(resolved)
        except OSError:
            continue
    return targets
