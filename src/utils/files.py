"""Filesystem traversal and safe text reading helpers."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

# Extensions whose contents are worth scanning for crypto misuse / key material.
DEFAULT_SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".java",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".go",
        ".rb",
        ".php",
        ".c",
        ".cc",
        ".cpp",
        ".h",
        ".hpp",
        ".cs",
        ".kt",
        ".scala",
        ".rs",
        ".swift",
        ".sh",
        ".bash",
        ".pl",
        ".lua",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".properties",
        ".xml",
        ".tf",
        ".pem",
        ".crt",
        ".cer",
        ".key",
        ".txt",
    }
)

# Directories never worth descending into.
DEFAULT_EXCLUDE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "venv",
        ".venv",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "dist",
        "build",
        ".tox",
        ".idea",
        ".vscode",
        "site-packages",
    }
)

# Skip absurdly large files -- they are almost always data, not source.
MAX_FILE_BYTES = 5 * 1024 * 1024


def is_probably_binary(sample: bytes) -> bool:
    """Heuristic: treat a file as binary if its head contains a NUL byte."""
    return b"\x00" in sample


def iter_files(
    root: str,
    extensions: frozenset[str] | None = None,
    exclude_dirs: frozenset[str] | None = None,
) -> Iterator[Path]:
    """Yield candidate files under *root* (or *root* itself if it is a file).

    Files whose extension is not in *extensions* are skipped, except that a
    single explicitly named file is always yielded so users can target one
    artifact directly.
    """
    extensions = extensions if extensions is not None else DEFAULT_SOURCE_EXTENSIONS
    exclude_dirs = exclude_dirs if exclude_dirs is not None else DEFAULT_EXCLUDE_DIRS
    path = Path(root)

    if path.is_file():
        yield path
        return

    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs]
        for name in sorted(filenames):
            candidate = Path(dirpath) / name
            if candidate.suffix.lower() in extensions or name.startswith("."):
                yield candidate


def read_text(path: Path, max_bytes: int = MAX_FILE_BYTES) -> str | None:
    """Return the UTF-8 text of *path*, or ``None`` if binary/oversized/unreadable."""
    try:
        if path.stat().st_size > max_bytes:
            return None
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError:
        return None
    if is_probably_binary(data[:4096]):
        return None
    return data.decode("utf-8", errors="replace")
