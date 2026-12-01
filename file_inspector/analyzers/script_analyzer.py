"""Static analyzer for script artifacts (.ps1, .vbs, .bat, .cmd, .js, .hta)."""

from __future__ import annotations

import re
from pathlib import Path

from file_inspector.core.models import ScriptInfo
from file_inspector.core.utils import shannon_entropy

BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/=])")

SCRIPT_INDICATORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("encoded_command_flag", re.compile(r"(?:^|\s)-(?:e|en|enc|encodedcommand)\s+", re.IGNORECASE)),
    ("invoke_expression", re.compile(r"\b(?:Invoke-Expression|IEX)\b", re.IGNORECASE)),
    ("download_cradle", re.compile(r"\b(?:DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest)\b", re.IGNORECASE)),
    ("base64_decode", re.compile(r"\bFromBase64String\b", re.IGNORECASE)),
    ("hidden_window", re.compile(r"-(?:w|windowstyle)\s+hidden\b", re.IGNORECASE)),
    ("defender_tamper", re.compile(r"\bAdd-MpPreference\b.*Exclusion", re.IGNORECASE)),
    ("amsi_bypass_ref", re.compile(r"\b(?:AmsiUtils|amsiInitFailed)\b", re.IGNORECASE)),
    ("wsh_execution", re.compile(r"\b(?:WScript\.Shell|Shell\.Application|Scripting\.FileSystemObject)\b", re.IGNORECASE)),
    ("lolbin_invocation", re.compile(r"\b(?:mshta|rundll32|regsvr32|certutil\s+-urlcache)\b", re.IGNORECASE)),
)


def analyze_script(path: Path, data: bytes | None = None) -> ScriptInfo | None:
    """Inspect a script file for obfuscation, high entropy, Base64 blobs, and LOLBin indicators."""
    raw = data if data is not None else path.read_bytes()
    text = _decode_text(raw)
    if text is None:
        return None

    lines = text.splitlines()
    char_count = len(text)
    entropy = shannon_entropy(raw)
    b64_matches = BASE64_BLOB_RE.findall(text)

    # Measure characters commonly abused in PowerShell / Batch obfuscation
    obf_chars = sum(text.count(ch) for ch in ("`", "^"))
    obfuscation_ratio = round(obf_chars / max(char_count, 1), 4)

    matched_indicators = [
        label for label, pattern in SCRIPT_INDICATORS if pattern.search(text)
    ]

    return ScriptInfo(
        line_count=len(lines),
        char_count=char_count,
        entropy=entropy,
        base64_blob_count=len(b64_matches),
        obfuscation_ratio=obfuscation_ratio,
        matched_indicators=matched_indicators,
    )


def _decode_text(raw: bytes) -> str | None:
    if not raw:
        return ""
    # Skip obvious binary blobs containing null bytes unless UTF-16 BOM/pattern
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            pass
    for encoding in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return None
