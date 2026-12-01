"""Rich terminal reporting and JSON report serialization."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from file_inspector.core.models import ScanResult, Verdict

VERDICT_STYLES: dict[Verdict, str] = {
    Verdict.CLEAN: "bold green",
    Verdict.SUSPICIOUS: "bold yellow",
    Verdict.MALICIOUS: "bold red",
}


def render_inspect_result(result: ScanResult, console: Console) -> None:
    """Print a detailed single-file inspection report."""
    style = VERDICT_STYLES[result.verdict]
    header = (
        f"[bold]Path:[/bold] {result.path}\n"
        f"[bold]Verdict:[/bold] [{style}]{result.verdict.value}[/{style}]  "
        f"[bold]Risk Score:[/bold] {result.risk_score}/100\n"
        f"[bold]Size:[/bold] {result.size_bytes:,} bytes  "
        f"[bold]Entropy:[/bold] {result.overall_entropy:.4f}\n"
        f"[bold]SHA-256:[/bold] {result.sha256 or 'N/A'}\n"
        f"[bold]Signature:[/bold] {result.signature_status.value}"
        + (f" ({result.signer_subject})" if result.signer_subject else "")
    )
    if result.scan_error:
        header += f"\n[bold red]Error:[/bold red] {result.scan_error}"

    console.print(Panel(header, title="File Inspection Report", expand=False))

    if result.pe_info is not None:
        pe = result.pe_info
        sec_table = Table(title=f"PE Sections ({pe.machine}, {'64-bit' if pe.is_64bit else '32-bit'})")
        sec_table.add_column("Name", style="cyan")
        sec_table.add_column("VirtSize", justify="right")
        sec_table.add_column("RawSize", justify="right")
        sec_table.add_column("Entropy", justify="right")
        sec_table.add_column("Permissions")

        for sec in pe.sections:
            perms = []
            if sec.is_executable:
                perms.append("X")
            if sec.is_writable:
                perms.append("W")
            perm_str = "RWX" if sec.is_rwx else ("/".join(perms) or "R")
            ent_style = "red" if sec.entropy >= 7.0 else "white"
            sec_table.add_row(
                sec.name or "<unnamed>",
                f"{sec.virtual_size:,}",
                f"{sec.raw_size:,}",
                f"[{ent_style}]{sec.entropy:.3f}[/{ent_style}]",
                f"[red]{perm_str}[/red]" if sec.is_rwx else perm_str,
            )
        console.print(sec_table)

        if pe.suspicious_imports:
            imp_lines = [
                f"[bold]{group}:[/bold] {', '.join(apis)}"
                for group, apis in pe.suspicious_imports.items()
            ]
            console.print(Panel("\n".join(imp_lines), title="Sensitive API Imports", expand=False))

    if result.script_info is not None:
        sc = result.script_info
        script_summary = (
            f"[bold]Lines:[/bold] {sc.line_count}  "
            f"[bold]Chars:[/bold] {sc.char_count:,}  "
            f"[bold]Entropy:[/bold] {sc.entropy:.4f}\n"
            f"[bold]Base64 Blobs:[/bold] {sc.base64_blob_count}  "
            f"[bold]Obfuscation Char Ratio:[/bold] {sc.obfuscation_ratio:.2%}\n"
            f"[bold]Indicators:[/bold] {', '.join(sc.matched_indicators) or 'None'}"
        )
        console.print(Panel(script_summary, title="Script Analysis", expand=False))

    if result.findings:
        ftable = Table(title="Triggered Findings")
        ftable.add_column("Rule ID", style="magenta")
        ftable.add_column("Category")
        ftable.add_column("Points", justify="right")
        ftable.add_column("Description")
        for f in result.findings:
            ftable.add_row(f.rule_id, f.category, f"+{f.points}", f.description)
        console.print(ftable)
    else:
        console.print("[green]No suspicious findings triggered.[/green]")


def render_scan_summary(
    results: list[ScanResult],
    console: Console,
    include_clean: bool = False,
) -> None:
    """Print summary counters and flagged artifacts table for a directory scan."""
    counts = Counter(r.verdict for r in results if not r.scan_error)
    errors = sum(1 for r in results if r.scan_error)

    summary = (
        f"[bold]Total Files Checked:[/bold] {len(results)}   "
        f"[bold green]Clean:[/bold green] {counts[Verdict.CLEAN]}   "
        f"[bold yellow]Suspicious:[/bold yellow] {counts[Verdict.SUSPICIOUS]}   "
        f"[bold red]Malicious:[/bold red] {counts[Verdict.MALICIOUS]}   "
        f"[dim]Skipped/Errors:[/dim] {errors}"
    )
    console.print(Panel(summary, title="Scan Summary", expand=False))

    rows = [
        r for r in results
        if (include_clean or r.verdict != Verdict.CLEAN) and not r.scan_error
    ]
    rows.sort(key=lambda r: r.risk_score, reverse=True)

    if not rows:
        console.print("[green]No suspicious or malicious files detected.[/green]")
        return

    table = Table(title="Flagged Artifacts" if not include_clean else "All Scanned Artifacts")
    table.add_column("Verdict", width=11)
    table.add_column("Score", justify="right", width=6)
    table.add_column("Signature", width=12)
    table.add_column("Path", overflow="fold")
    table.add_column("Top Reasons", overflow="fold")

    for res in rows:
        style = VERDICT_STYLES[res.verdict]
        reasons = "; ".join(f.rule_id for f in res.findings[:3]) or "-"
        table.add_row(
            f"[{style}]{res.verdict.value}[/{style}]",
            str(res.risk_score),
            res.signature_status.value,
            res.path,
            reasons,
        )
    console.print(table)


def render_directory_breakdown(
    roots: list[Path],
    results: list[ScanResult],
    console: Console,
) -> None:
    """Print per-directory counts matching each result to its deepest target root."""
    resolved_roots = [r.resolve() for r in roots]
    ordered_roots = sorted(resolved_roots, key=lambda p: len(str(p)), reverse=True)
    buckets: dict[Path, list[ScanResult]] = {r: [] for r in resolved_roots}

    for res in results:
        res_path = Path(res.path).resolve()
        for root in ordered_roots:
            try:
                res_path.relative_to(root)
                buckets[root].append(res)
                break
            except ValueError:
                continue

    table = Table(title="Per-Directory Breakdown")
    table.add_column("Directory", overflow="fold")
    table.add_column("Files", justify="right")
    table.add_column("Clean", justify="right", style="green")
    table.add_column("Suspicious", justify="right", style="yellow")
    table.add_column("Malicious", justify="right", style="red")
    table.add_column("Errors", justify="right", style="dim")

    for root in resolved_roots:
        items = buckets.get(root, [])
        clean = sum(1 for r in items if r.verdict == Verdict.CLEAN and not r.scan_error)
        susp = sum(1 for r in items if r.verdict == Verdict.SUSPICIOUS and not r.scan_error)
        mal = sum(1 for r in items if r.verdict == Verdict.MALICIOUS and not r.scan_error)
        errs = sum(1 for r in items if r.scan_error)
        table.add_row(str(root), str(len(items)), str(clean), str(susp), str(mal), str(errs))

    console.print(table)


def write_json_report(results: list[ScanResult], output_path: Path) -> None:
    """Export all scan results as structured JSON."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "total": len(results),
        "summary": {
            "clean": sum(1 for r in results if r.verdict == Verdict.CLEAN and not r.scan_error),
            "suspicious": sum(1 for r in results if r.verdict == Verdict.SUSPICIOUS and not r.scan_error),
            "malicious": sum(1 for r in results if r.verdict == Verdict.MALICIOUS and not r.scan_error),
            "errors": sum(1 for r in results if r.scan_error),
        },
        "results": [r.to_dict() for r in results],
    }
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
