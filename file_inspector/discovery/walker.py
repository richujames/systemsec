"""Fast directory walker for discovering and inspecting target Windows artifacts."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from file_inspector.analyzers.sideload_analyzer import flag_dll_sideloading
from file_inspector.config import (
    DEFAULT_SKIP_DIR_NAMES,
    TARGET_EXTENSIONS,
)
from file_inspector.core.cache import ScanCache
from file_inspector.core.models import ScanResult
from file_inspector.detection.scorer import inspect_file


def discover_files(
    roots: Iterable[Path],
    extensions: frozenset[str] = TARGET_EXTENSIONS,
    skip_dirs: frozenset[str] = DEFAULT_SKIP_DIR_NAMES,
    max_files: int | None = None,
    max_per_dir: int | None = None,
    all_files: bool = False,
) -> list[Path]:
    """Recursively collect candidate files under `roots` without crashing on protected dirs."""
    discovered: list[Path] = []
    seen_files: set[Path] = set()
    visited_dirs: set[Path] = set()

    for root in roots:
        root_resolved = Path(root).resolve()
        if not root_resolved.exists():
            continue
        root_count = 0
        stack: list[Path] = [root_resolved]

        while stack:
            current = stack.pop()
            if current in visited_dirs:
                continue
            visited_dirs.add(current)

            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if entry.name.lower() in skip_dirs:
                                    continue
                                stack.append(Path(entry.path).resolve())
                            elif entry.is_file(follow_symlinks=False):
                                if all_files or Path(entry.name).suffix.lower() in extensions:
                                    resolved_file = Path(entry.path).resolve()
                                    if resolved_file not in seen_files:
                                        seen_files.add(resolved_file)
                                        discovered.append(resolved_file)
                                        root_count += 1
                                        if max_files is not None and len(discovered) >= max_files:
                                            return discovered
                                        if max_per_dir is not None and root_count >= max_per_dir:
                                            stack.clear()
                                            break
                        except OSError:
                            continue
            except OSError:
                continue

    return discovered


def _inspect_with_cache(
    file_path: Path,
    cache: ScanCache | None,
    verify_sig: bool,
) -> tuple[ScanResult, int, bool]:
    mtime_ns = 0
    if cache is not None:
        try:
            st = file_path.stat()
            mtime_ns = st.st_mtime_ns
            cached = cache.get(str(file_path.resolve()), st.st_size, mtime_ns)
            if cached is not None:
                return cached, mtime_ns, True
        except OSError:
            mtime_ns = 0
    return inspect_file(file_path, verify_sig=verify_sig), mtime_ns, False


def scan_directories(
    roots: Iterable[Path],
    cache: ScanCache | None = None,
    verify_sig: bool = True,
    max_files: int | None = None,
    max_per_dir: int | None = None,
    all_files: bool = False,
    check_sideloading: bool = True,
    workers: int = 1,
    on_progress: Callable[[int, int, Path], None] | None = None,
) -> list[ScanResult]:
    """Discover and inspect files under `roots`, optionally using `cache` and worker threads."""
    files = discover_files(
        roots=roots, max_files=max_files, max_per_dir=max_per_dir, all_files=all_files
    )
    total = len(files)
    results: list[ScanResult] = []

    if workers <= 1 or total <= 1:
        for idx, file_path in enumerate(files, start=1):
            if on_progress is not None:
                on_progress(idx, total, file_path)
            result, mtime_ns, from_cache = _inspect_with_cache(file_path, cache, verify_sig)
            if cache is not None and not from_cache and mtime_ns:
                cache.put(result, mtime_ns)
            results.append(result)
    else:
        completed = 0
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(_inspect_with_cache, file_path, cache, verify_sig): file_path
                for file_path in files
            }
            for future in as_completed(futures):
                completed += 1
                file_path = futures[future]
                if on_progress is not None:
                    on_progress(completed, total, file_path)
                result, mtime_ns, from_cache = future.result()
                if cache is not None and not from_cache and mtime_ns:
                    cache.put(result, mtime_ns)
                results.append(result)

    if check_sideloading:
        flag_dll_sideloading(results)

    if cache is not None:
        cache.save()

    return results
