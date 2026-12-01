"""Lightweight JSON-backed scan cache keyed by file path, size, mtime, and SHA-256."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from file_inspector.core.models import (
    Finding,
    PEInfo,
    ScanResult,
    ScriptInfo,
    SectionInfo,
    SignatureStatus,
    Verdict,
)


class ScanCache:
    """Persist scan results across runs so unchanged files are skipped."""

    def __init__(self, cache_path: Path | None = None) -> None:
        self.cache_path = cache_path
        self._entries: dict[str, dict[str, Any]] = {}
        if cache_path and cache_path.exists():
            self._load()

    def _load(self) -> None:
        assert self.cache_path is not None
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._entries = raw
        except (OSError, json.JSONDecodeError):
            self._entries = {}

    def save(self) -> None:
        if not self.cache_path:
            return
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(json.dumps(self._entries, indent=2), encoding="utf-8")

    def get(self, path: str, size_bytes: int, mtime_ns: int) -> ScanResult | None:
        entry = self._entries.get(path.lower())
        if not entry:
            return None
        if entry.get("size_bytes") != size_bytes or entry.get("mtime_ns") != mtime_ns:
            return None
        return _deserialize_result(entry["result"])

    def put(self, result: ScanResult, mtime_ns: int) -> None:
        if result.scan_error is not None:
            return
        self._entries[result.path.lower()] = {
            "size_bytes": result.size_bytes,
            "mtime_ns": mtime_ns,
            "result": result.to_dict(),
        }


def _deserialize_result(data: dict[str, Any]) -> ScanResult:
    pe_data = data.get("pe_info")
    pe_info = None
    if isinstance(pe_data, dict):
        sections = [SectionInfo(**s) for s in pe_data.get("sections", [])]
        pe_copy = dict(pe_data)
        pe_copy["sections"] = sections
        pe_info = PEInfo(**pe_copy)

    script_data = data.get("script_info")
    script_info = ScriptInfo(**script_data) if isinstance(script_data, dict) else None

    findings = [Finding(**f) for f in data.get("findings", [])]

    return ScanResult(
        path=data["path"],
        size_bytes=data["size_bytes"],
        sha256=data["sha256"],
        extension=data["extension"],
        is_pe_magic=data["is_pe_magic"],
        overall_entropy=data["overall_entropy"],
        signature_status=SignatureStatus(data["signature_status"]),
        signer_subject=data.get("signer_subject"),
        pe_info=pe_info,
        script_info=script_info,
        risk_score=data["risk_score"],
        verdict=Verdict(data["verdict"]),
        findings=findings,
        scan_error=data.get("scan_error"),
    )
