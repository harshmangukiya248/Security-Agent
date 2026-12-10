"""Read-only git helpers. Never executes anything from the scanned repository."""

from __future__ import annotations

import os
import re
import subprocess
import threading
from collections.abc import Iterator
from pathlib import Path


def _env() -> dict[str, str]:
    return {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}


def _run(root: Path, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[bytes] | None:
    try:
        return subprocess.run(
            ["git", "-c", "core.quotepath=off", "-C", str(root), *args],
            capture_output=True,
            timeout=timeout,
            env=_env(),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def is_git_repo(root: Path) -> bool:
    proc = _run(root, "rev-parse", "--is-inside-work-tree")
    return bool(proc and proc.returncode == 0 and proc.stdout.strip() == b"true")


def tracked_files(root: Path) -> set[str] | None:
    """Paths (relative to root, posix) tracked by git, or None if not a git repo."""
    proc = _run(root, "ls-files", "-z")
    if not proc or proc.returncode != 0:
        return None
    return {p for p in proc.stdout.decode("utf-8", "replace").split("\0") if p}


_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)")


def history_added_lines(
    root: Path, max_commits: int = 500, max_bytes: int = 20_000_000, timeout: int = 60
) -> Iterator[tuple[str, str, int, str]]:
    """Yield (commit, path, line_no, text) for every line ever added under `root`."""
    cmd = [
        "git", "-c", "core.quotepath=off", "-C", str(root), "log", "-p", "--all", "--no-color",
        "-U0", "--no-ext-diff", f"--max-count={max_commits}", "--format=commit %H", "--", ".",
    ]  # fmt: skip
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_env())
    except OSError:
        return
    timer = threading.Timer(timeout, proc.kill)
    timer.start()
    commit = path = ""
    line_no = 0
    total = 0
    try:
        assert proc.stdout is not None
        for raw in proc.stdout:
            total += len(raw)
            if total > max_bytes:
                break
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            if line.startswith("commit ") and len(line) >= 47:
                commit = line[7:].strip()
            elif line.startswith("+++ "):
                target = line[4:]
                path = target[2:] if target.startswith("b/") else ""
            elif line.startswith("@@"):
                m = _HUNK.match(line)
                line_no = int(m.group(1)) if m else 0
            elif line.startswith("+") and not line.startswith("+++") and path:
                yield commit, path, line_no, line[1:]
                line_no += 1
    finally:
        timer.cancel()
        proc.kill()
        proc.wait()
