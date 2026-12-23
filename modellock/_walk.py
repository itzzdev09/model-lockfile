"""Walk a source tree, skipping environments, vendored code and caches."""
from __future__ import annotations

import os
from pathlib import Path

SKIP_DIRS = {".git", ".hg", ".svn", ".tox", ".nox", ".venv", "venv", "env",
             "node_modules", "site-packages", "__pycache__", "build", "dist",
             ".mypy_cache", ".pytest_cache", ".ruff_cache", ".ipynb_checkpoints",
             ".eggs"}


def source_files(root: str | Path, exts: set[str]) -> list[Path]:
    """Files under ``root`` with one of ``exts``. A file argument is always kept."""
    root = Path(root)
    if root.is_file():
        return [root]
    if not root.is_dir():
        raise FileNotFoundError(f"no such file or directory: {root}")
    out: list[Path] = []
    for base, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        out += [Path(base, n) for n in sorted(names)
                if os.path.splitext(n)[1].lower() in exts]
    return out
