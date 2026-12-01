"""Rule-based & metadata risk scoring engine for inspected file artifacts."""

from __future__ import annotations

from pathlib import Path

from file_inspector.analyzers.pe_analyzer import analyze_pe
from file_inspector.analyzers.script_analyzer import analyze_script
from file_inspector.analyzers.signature import verify_signature
from file_inspector.config import (
    HIGH_ENTROPY_THRESHOLD,
    HIGH_RISK_PATH_MARKERS,
    MALICIOUS_THRESHOLD,
    MAX_SCAN_FILE_BYTES,
    PE_EXTENSIONS,
    PROGRAM_FILES_MARKERS,
    SCRIPT_EXTENSIONS,
    SUSPICIOUS_THRESHOLD,
)
from file_inspector.core.models import (
    Finding,
    PEInfo,
    ScanResult,
    ScriptInfo,
    SignatureStatus,
    Verdict,
)
from file_inspector.core.utils import has_mz_header, sha256_file, shannon_entropy


def inspect_file(path: Path, verify_sig: bool = True) -> ScanResult:
    """Inspect a single file on disk and return its structured ScanResult."""
    resolved = path.resolve()
    ext = resolved.suffix.lower()

    try:
        stat = resolved.stat()
    except OSError as exc:
        return ScanResult(
            path=str(resolved),
            size_bytes=0,
            sha256="",
            extension=ext,
            is_pe_magic=False,
            overall_entropy=0.0,
            scan_error=f"stat failed: {exc}",
        )

    if stat.st_size > MAX_SCAN_FILE_BYTES:
        return ScanResult(
            path=str(resolved),
            size_bytes=stat.st_size,
            sha256="",
            extension=ext,
            is_pe_magic=False,
            overall_entropy=0.0,
            scan_error=f"skipped: exceeds max scan size ({MAX_SCAN_FILE_BYTES} bytes)",
        )

    try:
        data = resolved.read_bytes()
        sha256 = sha256_file(resolved) if len(data) == 0 else _sha256_bytes(data)
    except OSError as exc:
        return ScanResult(
            path=str(resolved),
            size_bytes=stat.st_size,
            sha256="",
            extension=ext,
            is_pe_magic=False,
            overall_entropy=0.0,
            scan_error=f"read failed: {exc}",
        )

    is_pe_magic = has_mz_header(data)
    overall_entropy = shannon_entropy(data)

    sig_status = SignatureStatus.NOT_APPLICABLE
    signer_subject: str | None = None
    pe_info: PEInfo | None = None
    script_info: ScriptInfo | None = None

    if is_pe_magic or ext in PE_EXTENSIONS:
        pe_info = analyze_pe(resolved, data=data)
        if verify_sig:
            sig_status, signer_subject = verify_signature(resolved)

    if not is_pe_magic and ext in SCRIPT_EXTENSIONS:
        script_info = analyze_script(resolved, data=data)

    findings = _evaluate_findings(
        path=resolved,
        ext=ext,
        is_pe_magic=is_pe_magic,
        overall_entropy=overall_entropy,
        sig_status=sig_status,
        pe_info=pe_info,
        script_info=script_info,
    )

    risk_score = _compute_risk_score(findings, sig_status)
    verdict = _score_to_verdict(risk_score)

    return ScanResult(
        path=str(resolved),
        size_bytes=stat.st_size,
        sha256=sha256,
        extension=ext,
        is_pe_magic=is_pe_magic,
        overall_entropy=overall_entropy,
        signature_status=sig_status,
        signer_subject=signer_subject,
        pe_info=pe_info,
        script_info=script_info,
        risk_score=risk_score,
        verdict=verdict,
        findings=findings,
    )


def _sha256_bytes(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def _evaluate_findings(
    path: Path,
    ext: str,
    is_pe_magic: bool,
    overall_entropy: float,
    sig_status: SignatureStatus,
    pe_info: PEInfo | None,
    script_info: ScriptInfo | None,
) -> list[Finding]:
    findings: list[Finding] = []
    lower_path = str(path).lower()
    in_high_risk_dir = any(marker in lower_path for marker in HIGH_RISK_PATH_MARKERS)
    in_program_files = any(marker in lower_path for marker in PROGRAM_FILES_MARKERS)

    # 1. Extension spoofing: executable masquerading as document/script/other
    if is_pe_magic and ext not in PE_EXTENSIONS:
        findings.append(
            Finding(
                rule_id="PE_EXTENSION_MISMATCH",
                category="masquerading",
                description=f"File has MZ/PE executable header despite '{ext or '<none>'}' extension",
                points=45,
            )
        )

    # 2. Digital signature checks (PE binaries)
    if sig_status == SignatureStatus.INVALID:
        findings.append(
            Finding(
                rule_id="INVALID_SIGNATURE",
                category="integrity",
                description="Authenticode signature is invalid, untrusted, or tampered",
                points=45,
            )
        )
    elif sig_status == SignatureStatus.UNSIGNED and (pe_info is not None or ext in PE_EXTENSIONS):
        if in_high_risk_dir:
            findings.append(
                Finding(
                    rule_id="UNSIGNED_PE_HIGH_RISK_PATH",
                    category="integrity",
                    description="Unsigned executable/DLL located in a user-writable high-risk directory",
                    points=25,
                )
            )
        elif in_program_files:
            findings.append(
                Finding(
                    rule_id="UNSIGNED_PE_PROGRAM_FILES",
                    category="integrity",
                    description="Unsigned executable/DLL inside Program Files",
                    points=15,
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="UNSIGNED_PE",
                    category="integrity",
                    description="Executable/DLL lacks a valid digital signature",
                    points=10,
                )
            )

    # 3. PE header / section / import indicators
    if pe_info is not None:
        if pe_info.max_section_entropy >= HIGH_ENTROPY_THRESHOLD:
            findings.append(
                Finding(
                    rule_id="PE_HIGH_SECTION_ENTROPY",
                    category="packing",
                    description=(
                        f"High section entropy ({pe_info.max_section_entropy:.2f}) suggests packing or encryption"
                    ),
                    points=25,
                )
            )
        elif overall_entropy >= HIGH_ENTROPY_THRESHOLD:
            findings.append(
                Finding(
                    rule_id="HIGH_FILE_ENTROPY",
                    category="packing",
                    description=f"High overall file entropy ({overall_entropy:.2f})",
                    points=15,
                )
            )

        if pe_info.rwx_sections:
            findings.append(
                Finding(
                    rule_id="PE_RWX_SECTION",
                    category="memory_anomaly",
                    description=f"Writable + Executable (RWX) PE sections: {', '.join(pe_info.rwx_sections)}",
                    points=30,
                )
            )

        if pe_info.suspicious_section_names:
            findings.append(
                Finding(
                    rule_id="PE_PACKER_SECTION",
                    category="packing",
                    description=f"Known packer section names: {', '.join(pe_info.suspicious_section_names)}",
                    points=20,
                )
            )

        inj_apis = pe_info.suspicious_imports.get("injection_memory", [])
        if len(inj_apis) >= 2:
            findings.append(
                Finding(
                    rule_id="PE_INJECTION_IMPORTS",
                    category="behavior_capability",
                    description=f"Imports multiple process-injection APIs: {', '.join(inj_apis)}",
                    points=30,
                )
            )
        elif len(inj_apis) == 1:
            findings.append(
                Finding(
                    rule_id="PE_MEMORY_API_IMPORT",
                    category="behavior_capability",
                    description=f"Imports sensitive memory manipulation API: {inj_apis[0]}",
                    points=10,
                )
            )

        exec_apis = pe_info.suspicious_imports.get("execution_network", [])
        if exec_apis:
            findings.append(
                Finding(
                    rule_id="PE_EXEC_NET_IMPORTS",
                    category="behavior_capability",
                    description=f"Imports process execution/download APIs: {', '.join(exec_apis[:5])}",
                    points=10,
                )
            )

    # 4. Script indicators (PowerShell, VBS, Batch, HTA, JS)
    if script_info is not None:
        if script_info.matched_indicators:
            pts = min(50, 15 * len(script_info.matched_indicators))
            findings.append(
                Finding(
                    rule_id="SCRIPT_SUSPICIOUS_INDICATORS",
                    category="script_behavior",
                    description=(
                        f"Matched {len(script_info.matched_indicators)} suspicious script patterns: "
                        + ", ".join(script_info.matched_indicators)
                    ),
                    points=pts,
                )
            )

        if script_info.base64_blob_count > 0:
            findings.append(
                Finding(
                    rule_id="SCRIPT_BASE64_PAYLOAD",
                    category="obfuscation",
                    description=f"Contains {script_info.base64_blob_count} long Base64-encoded blob(s)",
                    points=25,
                )
            )

        if script_info.obfuscation_ratio >= 0.03:
            findings.append(
                Finding(
                    rule_id="SCRIPT_HIGH_OBFUSCATION_CHARS",
                    category="obfuscation",
                    description=(
                        f"Elevated obfuscation character ratio ({script_info.obfuscation_ratio:.2%})"
                    ),
                    points=20,
                )
            )

        if script_info.entropy >= 6.0:
            findings.append(
                Finding(
                    rule_id="SCRIPT_HIGH_ENTROPY",
                    category="obfuscation",
                    description=f"High script entropy ({script_info.entropy:.2f}) indicates encoding/obfuscation",
                    points=15,
                )
            )

        if in_high_risk_dir and (script_info.matched_indicators or script_info.base64_blob_count > 0):
            findings.append(
                Finding(
                    rule_id="SCRIPT_IN_HIGH_RISK_DIR",
                    category="context",
                    description="Suspicious script located inside a high-risk user-writable folder",
                    points=15,
                )
            )

    return findings


def _compute_risk_score(findings: list[Finding], sig_status: SignatureStatus) -> int:
    raw_score = sum(f.points for f in findings)
    # Validly signed binaries (unless masquerading or tampered) receive a trust reduction
    # so legitimate vendor software with packed resources or standard APIs avoids false positives.
    if sig_status == SignatureStatus.VALID:
        has_critical_tamper = any(
            f.rule_id in {"PE_EXTENSION_MISMATCH", "INVALID_SIGNATURE"} for f in findings
        )
        if not has_critical_tamper:
            raw_score = max(0, raw_score - 35)
    return min(100, max(0, raw_score))


def _score_to_verdict(score: int) -> Verdict:
    if score >= MALICIOUS_THRESHOLD:
        return Verdict.MALICIOUS
    if score >= SUSPICIOUS_THRESHOLD:
        return Verdict.SUSPICIOUS
    return Verdict.CLEAN
