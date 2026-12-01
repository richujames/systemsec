"""Structured data models for file inspection results and findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class SignatureStatus(str, Enum):
    VALID = "VALID"
    UNSIGNED = "UNSIGNED"
    INVALID = "INVALID"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    ERROR = "ERROR"


class Verdict(str, Enum):
    CLEAN = "CLEAN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"


@dataclass
class Finding:
    rule_id: str
    category: str
    description: str
    points: int


@dataclass
class SectionInfo:
    name: str
    virtual_size: int
    raw_size: int
    entropy: float
    is_executable: bool
    is_writable: bool
    is_rwx: bool


@dataclass
class PEInfo:
    is_64bit: bool
    machine: str
    compile_timestamp: int
    num_sections: int
    sections: list[SectionInfo] = field(default_factory=list)
    max_section_entropy: float = 0.0
    rwx_sections: list[str] = field(default_factory=list)
    suspicious_section_names: list[str] = field(default_factory=list)
    imported_dlls: list[str] = field(default_factory=list)
    suspicious_imports: dict[str, list[str]] = field(default_factory=dict)
    has_security_directory: bool = False
    has_overlay: bool = False
    overlay_bytes: int = 0


@dataclass
class ScriptInfo:
    line_count: int
    char_count: int
    entropy: float
    base64_blob_count: int = 0
    obfuscation_ratio: float = 0.0
    matched_indicators: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    path: str
    size_bytes: int
    sha256: str
    extension: str
    is_pe_magic: bool
    overall_entropy: float
    signature_status: SignatureStatus = SignatureStatus.NOT_APPLICABLE
    signer_subject: str | None = None
    pe_info: PEInfo | None = None
    script_info: ScriptInfo | None = None
    risk_score: int = 0
    verdict: Verdict = Verdict.CLEAN
    findings: list[Finding] = field(default_factory=list)
    scan_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize ScanResult into JSON-friendly dictionaries."""
        data = asdict(self)
        data["signature_status"] = self.signature_status.value
        data["verdict"] = self.verdict.value
        return data
