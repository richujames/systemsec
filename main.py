"""CLI entry point for Step 1: Windows File & Artifact Inspector."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from file_inspector.config import get_default_scan_targets, get_high_risk_directories
from file_inspector.core.cache import ScanCache
from file_inspector.detection.scorer import inspect_file
from file_inspector.discovery.walker import discover_files, scan_directories
from file_inspector.reporting.formatter import (
    render_directory_breakdown,
    render_inspect_result,
    render_scan_summary,
    write_json_report,
)

app = typer.Typer(
    name="file-inspector",
    help="Windows File & Artifact Inspector (Step 1 of Fileless Malware Detection Project).",
    no_args_is_help=True,
)
console = Console()


@app.command()
def inspect(
    file_path: Path = typer.Argument(..., exists=True, dir_okay=False, help="Path to a single file to inspect."),
    no_sig: bool = typer.Option(False, "--no-sig", help="Skip Windows Authenticode signature verification."),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Optional path to save JSON report."),
) -> None:
    """Deeply inspect a single executable, DLL, or script."""
    result = inspect_file(file_path, verify_sig=not no_sig)
    render_inspect_result(result, console)
    if json_out is not None:
        write_json_report([result], json_out)
        console.print(f"[dim]Report written to {json_out}[/dim]")


@app.command()
def scan(
    paths: list[Path] = typer.Argument(None, help="Directory path(s) to scan."),
    default_targets: bool = typer.Option(
        False, "--default-targets", help="Scan all high-risk paths + Program Files."
    ),
    high_risk_only: bool = typer.Option(
        False, "--high-risk-only", help="Scan only user-writable/staging high-risk paths (AppData, Temp, Downloads, etc.)."
    ),
    workers: int = typer.Option(4, "--workers", min=1, max=16, help="Number of worker threads."),
    max_files: Optional[int] = typer.Option(None, "--max-files", min=1, help="Limit number of files scanned."),
    all_files: bool = typer.Option(False, "--all-files", help="Scan all files instead of target PE/script extensions."),
    include_clean: bool = typer.Option(False, "--include-clean", help="Include CLEAN files in the output table."),
    no_sig: bool = typer.Option(False, "--no-sig", help="Skip Authenticode signature verification."),
    no_cache: bool = typer.Option(False, "--no-cache", help="Disable SHA-256/mtime scan cache."),
    cache_file: Path = typer.Option(
        Path(".inspector_cache.json"), "--cache-file", help="Path to JSON scan cache."
    ),
    json_out: Optional[Path] = typer.Option(None, "--json", help="Save full scan results to JSON."),
) -> None:
    """Scan one or more directories for suspicious executables, DLLs, and scripts."""
    target_paths = list(paths) if paths else []
    if high_risk_only:
        target_paths.extend(get_high_risk_directories())
    elif default_targets:
        target_paths.extend(get_default_scan_targets())

    if not target_paths:
        console.print("[red]Provide directory paths or pass --default-targets / --high-risk-only.[/red]")
        raise typer.Exit(code=2)

    cache = None if no_cache else ScanCache(cache_file)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=console,
        transient=True,
    ) as progress:
        task_id = progress.add_task("Discovering target files...", total=None)
        candidate_count = len(discover_files(target_paths, max_files=max_files, all_files=all_files))
        progress.update(task_id, description="Inspecting files...", total=max(candidate_count, 1))

        def _on_progress(idx: int, total: int, cur_path: Path) -> None:
            progress.update(
                task_id,
                completed=idx,
                total=max(total, 1),
                description=f"Inspecting: {cur_path.name}",
            )

        results = scan_directories(
            roots=target_paths,
            cache=cache,
            verify_sig=not no_sig,
            max_files=max_files,
            all_files=all_files,
            workers=workers,
            on_progress=_on_progress,
        )

    if len(target_paths) > 1:
        render_directory_breakdown(target_paths, results, console)
    render_scan_summary(results, console, include_clean=include_clean)
    if json_out is not None:
        write_json_report(results, json_out)
        console.print(f"[dim]Report written to {json_out}[/dim]")


@app.command()
def targets(
    high_risk_only: bool = typer.Option(
        False, "--high-risk-only", help="Show only user-writable/staging high-risk directories."
    ),
) -> None:
    """List the Windows directories targeted by --default-targets and scan_all.py."""
    dirs = get_high_risk_directories() if high_risk_only else get_default_scan_targets()
    for p in dirs:
        console.print(f"- {p}")


if __name__ == "__main__":
    app()
