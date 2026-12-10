"""File discovery. Never follows links outside the root; skips vendored, binary and huge files."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = frozenset(
    {
        ".git", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build",
        ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox", ".turbo", "coverage",
        ".idea", ".gradle", "site-packages",
    }
)  # fmt: skip

BINARY_EXT = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".pdf", ".zip", ".gz", ".tgz",
        ".tar", ".7z", ".rar", ".jar", ".class", ".exe", ".dll", ".so", ".dylib", ".bin", ".woff",
        ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".wasm", ".pyc", ".pyd",
        ".docx", ".xlsx", ".pptx", ".sqlite", ".db", ".lockb",
    }
)  # fmt: skip

MAX_BYTES = 1_000_000


@dataclass(frozen=True)
class SourceFile:
    path: Path
    rel: str  # posix-style path relative to the scan root
    size: int

    @property
    def name(self) -> str:
        return self.rel.rsplit("/", 1)[-1]

    @property
    def suffix(self) -> str:
        n = self.name
        return n[n.rfind(".") :].lower() if "." in n else ""


def _within(root: Path, p: Path) -> bool:
    try:
        p.resolve().relative_to(root)
    except (ValueError, OSError):
        return False
    return True


def _looks_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return b"\x00" in fh.read(2048)
    except OSError:
        return True


def iter_files(root: Path, max_bytes: int = MAX_BYTES) -> list[SourceFile]:
    root = root.resolve()
    out: list[SourceFile] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            if fname.startswith("security-report."):
                continue
            full = Path(dirpath) / fname
            if full.is_symlink() and not _within(root, full):
                continue
            ext = full.suffix.lower()
            if ext in BINARY_EXT:
                continue
            try:
                size = full.stat().st_size
            except OSError:
                continue
            if size > max_bytes or not full.is_file():
                continue
            if _looks_binary(full):
                continue
            rel = full.relative_to(root).as_posix()
            out.append(SourceFile(path=full, rel=rel, size=size))
    return out
