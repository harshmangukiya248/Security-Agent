"""Real secscout inside the real pipeline (fake Dev/Test agents, no model calls, no network)."""

from pathlib import Path

from secscout import scan
from secscout.testing_fixtures import build_clean_sample, build_vuln_sample

from buildcrew.contracts import RunStatus

from .helpers import Harness, dev_writes, git, make_cfg, qa_writes

# Assembled at runtime so no secret-shaped literal exists in this repository.
LEAK = "AWS_ACCESS_KEY_ID = '" + "AKIA" + "ABCDEFGHIJKLMNOP" + "'\n"


def real_scan_cfg(tmp_path: Path):  # type: ignore[no-untyped-def]
    cfg = make_cfg(tmp_path)
    cfg.security.llm = False
    cfg.security.online = False
    return cfg


def test_preexisting_vulnerabilities_do_not_block_but_new_secret_does_until_fixed(tmp_path: Path) -> None:
    repo = tmp_path / "vuln"
    expected = build_vuln_sample(repo)
    assert expected  # the sample really is vulnerable
    base_report = scan(repo, online=False, llm=False)
    assert any(f.severity in ("Critical", "High") for f in base_report.findings)

    h = Harness(tmp_path, {
        "dev": [dev_writes("settings.py", LEAK), dev_writes("settings.py", "AWS_REGION = 'eu-west-1'\n")],
        "test": [qa_writes(), qa_writes()],
    }, repo=repo, cfg=real_scan_cfg(tmp_path))
    # scan_fn=None -> real secscout is used
    h.pipeline.scan_fn = None
    state = h.run()

    assert state.status == RunStatus.AWAITING_APPROVAL, state.blocked_reason
    assert state.counters.security_to_dev == 1, "the leaked key must have been sent back to Dev exactly once"
    assert "AKIA" not in h.calls("dev")[1].prompt, "feedback must not echo the secret value"
    assert "SEC-SECRET" in h.calls("dev")[1].prompt
    sec_gates = [g for g in state.gates if g.name == "security"]
    assert not sec_gates[0].passed and sec_gates[-1].passed
    assert sec_gates[-1].metrics["pre_existing_blocking"] >= 1  # old issues counted but tolerated

    # the leaked key is not reachable anywhere in the final branch (history was squashed)
    wt = Path(state.worktree)
    history = git(wt, "log", f"{state.base_sha}..HEAD", "-p")
    assert "ABCDEFGHIJKLMNOP" not in history
    # and it never reached the trace or the run directory artifacts
    blob = " ".join(str(dict(s.attributes)) for s in h.spans.get_finished_spans())
    assert "ABCDEFGHIJKLMNOP" not in blob
    for f in h.store.dir(state.run_id).rglob("*.json*"):
        assert "ABCDEFGHIJKLMNOP" not in f.read_text(encoding="utf-8", errors="ignore"), f


def test_clean_project_passes_first_time(tmp_path: Path) -> None:
    repo = tmp_path / "clean"
    build_clean_sample(repo)
    h = Harness(tmp_path, {"dev": dev_writes("notes.md", "# notes\n"), "test": qa_writes()},
                repo=repo, cfg=real_scan_cfg(tmp_path))
    h.pipeline.scan_fn = None
    state = h.run()
    assert state.status == RunStatus.AWAITING_APPROVAL, state.blocked_reason
    assert state.counters.security_to_dev == 0
    report = next(s for s in state.stages if s.stage == "security")
    assert (h.store.dir(state.run_id) / report.artifact).is_file()
    assert (h.store.dir(state.run_id) / "security-iter1" / "security-report.sarif").is_file()
