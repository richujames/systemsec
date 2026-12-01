"""Directory-level check for potential DLL sideloading in Program Files and app folders."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path

from file_inspector.config import SUSPICIOUS_THRESHOLD, MALICIOUS_THRESHOLD
from file_inspector.core.models import Finding, ScanResult, SignatureStatus, Verdict


def flag_dll_sideloading(results: list[ScanResult]) -> None:
    """Annotate unsigned DLLs that share a directory with a validly signed EXE."""
    by_dir: dict[Path, list[ScanResult]] = defaultdict(list)
    for res in results:
        if res.scan_error:
            continue
        by_dir[Path(res.path).parent].append(res)

    for folder, items in by_dir.items():
        has_signed_exe = any(
            item.extension == ".exe" and item.signature_status == SignatureStatus.VALID
            for item in items
        )
        if not has_signed_exe:
            continue

        for item in items:
            if item.extension == ".dll" and item.signature_status == SignatureStatus.UNSIGNED:
                if any(f.rule_id == "DLL_SIDELOAD_RISK" for f in item.findings):
                    continue
                finding = Finding(
                    rule_id="DLL_SIDELOAD_RISK",
                    category="integrity",
                    description=(
                        f"Unsigned DLL sits alongside a validly signed EXE in '{folder}'"
                    ),
                    points=25,
                )
                item.findings.append(finding)
                item.risk_score = min(100, item.risk_score + finding.points)
                if item.risk_score >= MALICIOUS_THRESHOLD:
                    item.verdict = Verdict.MALICIOUS
                elif item.risk_score >= SUSPICIOUS_THRESHOLD:
                    item.verdict = Verdict.SUSPICIOUS
