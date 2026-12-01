"""Single-command runner to inspect all Windows high-risk directories (and Program Files) at once."""

from __future__ import annotations

import argparse
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn

from file_inspector.config import get_default_scan_targets, get_high_risk_directories
from file_inspector.core.cache import ScanCache
from file_inspector.core.models import ScanResult
from file_inspector.discovery.walker import discover_files, scan_directories
from file_inspector.reporting.formatter import (
    render_directory_breakdown,
    render_scan_summary,
    write_json_report,
)


def run_all_high_risk_scan(
    target_dirs: list[Path] | None = None,
    high_risk_only: bool = False,
    workers: int = 4,
    max_files: int | None = None,
    max_per_dir: int | None = None,
    verify_sig: bool = True,
    use_cache: bool = True,
    cache_path: Path = Path(".inspector_cache.json"),
    output_json: Path | None = Path("reports/high_risk_scan.json"),
    include_clean: bool = False,
    console: Console | None = None,
) -> list[ScanResult]:
    """Scan all configured high-risk Windows directories in one pass and render reports."""
    out = console or Console()
    if target_dirs is not None:
        roots = [Path(d).resolve() for d in target_dirs if Path(d).exists()]
    elif high_risk_only:
        roots = get_high_risk_directories()
    else:
        roots = get_default_scan_targets()

    dir_list = "\n".join(f"• {p}" for p in roots) or "None found"
    out.print(Panel(dir_list, title="Target Directories Queued for Unified Scan", expand=False))

    if not roots:
        return []

    cache = ScanCache(cache_path) if use_cache else None

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TaskProgressColumn(),
        console=out,
        transient=True,
    ) as progress:
        task_id = progress.add_task("Discovering artifacts across all directories...", total=None)
        total_candidates = len(
            discover_files(roots, max_files=max_files, max_per_dir=max_per_dir)
        )
        progress.update(
            task_id,
            description="Inspecting artifacts...",
            total=max(total_candidates, 1),
        )

        def _on_progress(idx: int, total: int, cur_path: Path) -> None:
            progress.update(
                task_id,
                completed=idx,
                total=max(total, 1),
                description=f"Inspecting: {cur_path.name}",
            )

        results = scan_directories(
            roots=roots,
            cache=cache,
            verify_sig=verify_sig,
            max_files=max_files,
            max_per_dir=max_per_dir,
            workers=workers,
            on_progress=_on_progress,
        )

    render_directory_breakdown(roots, results, out)
    render_scan_summary(results, out, include_clean=include_clean)

    if output_json is not None:
        write_json_report(results, output_json)
        out.print(f"[dim]Combined JSON report saved to {output_json}[/dim]")

    return results


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Analyze all Windows high-risk directories (AppData, Temp, Downloads, ProgramData, Public, Startup, Program Files) at once."
    )
    parser.add_argument(
        "--high-risk-only",
        action="store_true",
        help="Scan only user-writable/staging high-risk folders (skip Program Files).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Number of concurrent worker threads (default: 4).",
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=None,
        help="Optional cap on total files scanned across all directories.",
    )
    parser.add_argument(
        "--max-per-dir",
        type=int,
        default=None,
        help="Optional cap on files scanned per target directory (great for quick demos).",
    )
    parser.add_argument(
        "--no-sig",
        action="store_true",
        help="Skip Authenticode signature verification.",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Disable SHA-256/mtime scan cache.",
    )
    parser.add_argument(
        "--include-clean",
        action="store_true",
        help="Show CLEAN files in the detailed results table.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("reports/high_risk_scan.json"),
        help="Output JSON report path (default: reports/high_risk_scan.json).",
    )
    args = parser.parse_args()

    run_all_high_risk_scan(
        high_risk_only=args.high_risk_only,
        workers=args.workers,
        max_files=args.max_files,
        max_per_dir=args.max_per_dir,
        verify_sig=not args.no_sig,
        use_cache=not args.no_cache,
        output_json=args.output,
        include_clean=args.include_clean,
    )


if __name__ == "__main__":
    main()
