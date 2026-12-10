import subprocess
from pathlib import Path

import pytest

from buildcrew.sandbox import worktree as wt


def make_repo(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    run = lambda *a: subprocess.run(["git", *a], cwd=path, check=True, capture_output=True)  # noqa: E731
    run("init", "-q", "-b", "main")
    run("config", "user.email", "t@t")
    run("config", "user.name", "t")
    (path / "README.md").write_text("hi\n", encoding="utf-8")
    run("add", "-A")
    run("commit", "-q", "-m", "init")
    return path


def test_worktree_lifecycle(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    runs = tmp_path / "runs"
    w = wt.create_worktree(repo, runs, "r1")
    assert w.path.is_dir() and w.branch == "crew/r1" and len(w.base_sha) == 40
    assert not wt.has_changes(w.path)

    (w.path / "a.txt").write_text("x", encoding="utf-8")
    (w.path / "README.md").write_text("changed\n", encoding="utf-8")
    assert sorted(wt.changed_paths(w.path)) == ["README.md", "a.txt"]
    sha = wt.commit_all(w.path, "feat: a")
    assert sha and wt.commit_all(w.path, "nothing") is None
    assert sorted(wt.files_changed_since(w.path, w.base_sha)) == ["README.md", "a.txt"]
    stat, diff = wt.diff_since(w.path, w.base_sha)
    assert "a.txt" in stat and "changed" in diff

    # main repo untouched, user git config untouched
    assert (repo / "README.md").read_text(encoding="utf-8") == "hi\n"
    log = subprocess.run(["git", "log", "-1", "--format=%an"], cwd=w.path, capture_output=True, text=True)
    assert log.stdout.strip() == "BuildCrew"

    wt.remove_worktree(repo, w.path)
    assert not w.path.exists()
    assert "crew/r1" in subprocess.run(["git", "branch"], cwd=repo, capture_output=True, text=True).stdout


def test_revert_paths(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "repo")
    w = wt.create_worktree(repo, tmp_path / "runs", "r2")
    (w.path / "README.md").write_text("tampered\n", encoding="utf-8")
    (w.path / "new.txt").write_text("n", encoding="utf-8")
    wt.revert_paths(w.path, ["README.md", "new.txt"])
    assert (w.path / "README.md").read_text(encoding="utf-8") == "hi\n"
    assert not (w.path / "new.txt").exists()


def test_not_a_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert not wt.is_git_repo(tmp_path)
    with pytest.raises(wt.GitError):
        wt.create_worktree(tmp_path, tmp_path / "runs", "x")
