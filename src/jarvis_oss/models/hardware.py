"""Host facts for model sizing: RAM, Apple Silicon, free disk, and a rough fit check."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from pathlib import Path

GB = 1024**3
FIT_RATIO = 0.70


def ram_bytes() -> int | None:
    try:
        out = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, check=False, timeout=5)
        if out.returncode == 0 and out.stdout.strip().isdigit():
            return int(out.stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (ValueError, OSError, AttributeError):
        return None


def ram_gb() -> float | None:
    n = ram_bytes()
    return round(n / GB, 1) if n else None


def is_apple_silicon() -> bool:
    return platform.system() == "Darwin" and platform.machine() == "arm64"


def free_disk_gb(path: str | Path) -> float:
    p = Path(path)
    while not p.exists() and p != p.parent:
        p = p.parent
    return shutil.disk_usage(p).free / GB


def kv_cache_gb(params_b: float | None, num_ctx: int) -> float:
    """Rough fp16 KV cache: ~0.125 GB per 1k tokens for an 8B model, scaled by size."""
    scale = (params_b or 8.0) / 8.0
    return num_ctx / 1024 * 0.125 * scale


def fit_warning(model: str, size_gb: float | None, params_b: float | None, num_ctx: int, ram: float | None) -> str | None:
    if not size_gb or not ram:
        return None
    need = size_gb + kv_cache_gb(params_b, num_ctx)
    if need > ram * FIT_RATIO:
        return f"{model}: ~{need:.1f} GB with a {num_ctx}-token context exceeds {FIT_RATIO:.0%} of {ram:.0f} GB RAM"
    return None
