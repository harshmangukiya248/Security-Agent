"""Isolated git worktree per run. The orchestrator (not the agents) owns all git writes."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path


class GitError(RuntimeError):
    pass


def git(cwd: Path | str, *args: str, timeout: int = 120, check: bool = True) -> str:
    proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["git", *args], cwd=str(cwd), capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise GitError(f"git {' '.join(args)} failed: {(proc.stderr or proc.stdout).strip()[:500]}")
    return proc.stdout


@dataclass
class Worktree:
    path: Path
    branch: str
    base_sha: str


def is_git_repo(path: Path) -> bool:
    try:
        return git(path, "rev-parse", "--is-inside-work-tree", check=False).strip() == "true"
    except (OSError, subprocess.SubprocessError):
        return False


def create_worktree(repo: Path, runs_dir: Path, run_id: str, base_ref: str = "HEAD") -> Worktree:
    """New worktree + branch `crew/<run_id>` cut from `base_ref` (uncommitted changes are NOT included)."""
    if not is_git_repo(repo):
        raise GitError(f"{repo} is not a git repository")
    base_sha = git(repo, "rev-parse", base_ref).strip()
    path = (runs_dir / run_id / "worktree").resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    branch = f"crew/{run_id}"
    git(repo, "worktree", "add", "-b", branch, str(path), base_sha, timeout=300)
    return Worktree(path=path, branch=branch, base_sha=base_sha)


def remove_worktree(repo: Path, path: Path) -> None:
    git(repo, "worktree", "remove", "--force", str(path), check=False)
    git(repo, "worktree", "prune", check=False)


def _identity_args() -> list[str]:
    # Commit as BuildCrew without touching the user's git config.
    return ["-c", "user.name=BuildCrew", "-c", "user.email=buildcrew@localhost", "-c", "commit.gpgsign=false"]


def has_changes(wt: Path) -> bool:
    return bool(git(wt, "status", "--porcelain").strip())


def changed_paths(wt: Path) -> list[str]:
    """Paths modified/added/removed in the working tree vs HEAD (untracked included), posix-relative."""
    out = git(wt, "status", "--porcelain", "-uall")
    paths: list[str] = []
    for line in out.splitlines():
        entry = line[3:].strip().strip('"')
        if " -> " in entry:
            entry = entry.split(" -> ", 1)[1]
        if entry:
            paths.append(entry.replace("\\", "/"))
    return paths


def revert_paths(wt: Path, paths: list[str]) -> None:
    """Undo working-tree changes to `paths` (restore tracked files, delete untracked ones)."""
    for p in paths:
        tracked = git(wt, "ls-files", "--error-unmatch", "--", p, check=False).strip()
        if tracked:
            git(wt, "checkout", "HEAD", "--", p, check=False)
        else:
            target = wt / p
            if target.is_file():
                target.unlink()


def commit_all(wt: Path, message: str) -> str | None:
    """Stage everything and commit. Returns the new sha, or None when there was nothing to commit."""
    if not has_changes(wt):
        return None
    git(wt, "add", "-A")
    git(wt, *_identity_args(), "commit", "-m", message, "--no-verify")
    return git(wt, "rev-parse", "HEAD").strip()


def squash_to_base(wt: Path, base_sha: str, message: str) -> str | None:
    """Collapse every crew commit into ONE commit on top of base (our own unpushed branch).

    Keeps the working tree intact. Without this, a secret the Dev agent leaked in iteration 1 and
    removed in iteration 2 would stay reachable in branch history and fail the security gate forever.
    """
    git(wt, "reset", "--soft", base_sha)
    if not git(wt, "status", "--porcelain").strip():
        return None
    git(wt, "add", "-A")
    git(wt, *_identity_args(), "commit", "-m", message, "--no-verify")
    return git(wt, "rev-parse", "HEAD").strip()


def diff_since(wt: Path, base_sha: str, max_chars: int = 60000) -> tuple[str, str]:
    """(stat, truncated full diff) between base and the current HEAD plus working tree."""
    stat = git(wt, "diff", "--stat", base_sha)
    full = git(wt, "diff", base_sha)
    if len(full) > max_chars:
        full = full[:max_chars] + f"\n... [diff truncated at {max_chars} chars; read files directly]"
    return stat, full


def files_changed_since(wt: Path, base_sha: str) -> list[str]:
    return [p for p in git(wt, "diff", "--name-only", base_sha).splitlines() if p]
