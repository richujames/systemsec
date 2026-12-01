"""Low-level file hashing, entropy calculation, and path helpers."""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from pathlib import Path


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (range 0.0 to 8.0)."""
    if not data:
        return 0.0
    length = len(data)
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute SHA-256 hex digest for a file without loading all of it at once."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def read_prefix(path: Path, length: int = 2) -> bytes:
    """Read the first `length` bytes of a file."""
    with path.open("rb") as handle:
        return handle.read(length)


def has_mz_header(data_or_prefix: bytes) -> bool:
    """Return True if bytes begin with the Windows MZ executable magic."""
    return len(data_or_prefix) >= 2 and data_or_prefix[:2] == b"MZ"
