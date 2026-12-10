from __future__ import annotations

import shutil
from pathlib import Path

import pytest

import secscout
from secscout.report import render_sarif, write_reports

REPO_SRC = Path(__file__).resolve().parents[1] / "src"


def test_every_planted_issue_is_found(samples, vuln_report):
    found = {(f.rule_id, f.path) for f in vuln_report.findings}
    missing = [(r, p) for r, p in samples["expected"].items() if (r, p) not in found]
    assert not missing, f"not detected: {missing}"
    if shutil.which("git"):
        assert ("SEC-SECRET-HISTORY", "old_creds.txt") in found


def test_vuln_sample_fails_gate_with_exit_1(vuln_report):
    assert not vuln_report.gate.passed
    assert vuln_report.exit_code == 1
    assert vuln_report.counts["Critical"] >= 3
    assert not vuln_report.incomplete
    assert vuln_report.profile.llm_usage
    assert "python" in vuln_report.profile.languages


def test_clean_sample_has_no_high_or_critical(clean_report):
    bad = [(f.rule_id, f.target) for f in clean_report.findings if f.severity in ("Critical", "High")]
    assert not bad
    assert clean_report.gate.passed and clean_report.exit_code == 0


def test_history_only_secret_is_reported_once_and_not_in_tree(samples, vuln_report):
    if not shutil.which("git"):
        pytest.skip("git not available")
    assert not (samples["vuln"] / "old_creds.txt").exists()
    hist = [f for f in vuln_report.findings if f.rule_id == "SEC-SECRET-HISTORY"]
    assert len(hist) == 1 and hist[0].path == "old_creds.txt"
    # secrets still present in the tree are not duplicated as history findings
    assert not any(f.path == "src/config.py" for f in hist)


def test_reports_never_contain_raw_secrets(samples, vuln_report, tmp_path):
    write_reports(vuln_report, tmp_path)
    text = "".join((tmp_path / n).read_text(encoding="utf-8") for n in
                   ("security-report.md", "security-report.json", "security-report.sarif"))
    for needle in (
        "AK" + "IA" + "QWERTY12" + "ASDFGH34",
        "q7Zr2kPd9X" + "vB4mTn8LwS1cYf",
        "4eC39HqLyjWDarjtT1zdp7dc",
        "Xk9mQ2" + "vL7pRt",
        "MIIEowIBAAKCAQEA",
    ):
        assert needle not in text
    # the redacted forms are what appear
    assert "*" in text


def _fp_map(report):
    return {(f.rule_id, f.path, f.fingerprint) for f in report.findings}


def test_fingerprints_survive_blank_lines_above_findings(samples, tmp_path):
    work = tmp_path / "copy"
    shutil.copytree(samples["vuln"], work, ignore=shutil.ignore_patterns(".git"))
    before = secscout.scan(work, online=False)
    changed = 0
    for rel in ("src/db.py", "src/calc.py", "src/run.py", "src/auth.py", "src/loader.py", "src/server.py",
                "src/agent.py", "src/config.py", "src/settings.py", "Dockerfile", ".env",
                "app/components/AdminPanel.tsx", "keys/server.pem"):
        p = work / rel
        body = p.read_text(encoding="utf-8")
        p.write_text("\n\n\n" + body, encoding="utf-8", newline="\n")
        changed += 1
    after = secscout.scan(work, online=False)
    assert changed >= 10
    assert _fp_map(before) == _fp_map(after)
    # ...while the line numbers did move
    b = {f.fingerprint: f.target for f in before.findings}
    a = {f.fingerprint: f.target for f in after.findings}
    assert any(b[k] != a[k] for k in b)


def test_fingerprint_changes_when_the_code_changes(samples, tmp_path):
    work = tmp_path / "copy"
    shutil.copytree(samples["vuln"], work, ignore=shutil.ignore_patterns(".git"))
    before = {f.fingerprint for f in secscout.scan(work, online=False).findings if f.rule_id == "SEC-SAST-EVAL"}
    p = work / "src/calc.py"
    p.write_text(p.read_text(encoding="utf-8").replace("eval(expr)", "eval(expr + '1')"), encoding="utf-8")
    after = {f.fingerprint for f in secscout.scan(work, online=False).findings if f.rule_id == "SEC-SAST-EVAL"}
    assert before and after and before != after


def test_finding_ids_are_unique_and_sorted_worst_first(vuln_report):
    ids = [f.id for f in vuln_report.findings]
    assert len(ids) == len(set(ids)) and all(ids)
    ranks = ["Critical", "High", "Medium", "Low", "Info"]
    order = [ranks.index(f.severity) for f in vuln_report.findings]
    assert order == sorted(order)


def test_secscout_source_contains_no_secrets():
    """Our own source must stay secret-free (fixtures are built at runtime)."""
    report = secscout.scan(REPO_SRC, online=False)
    leaks = [(f.rule_id, f.target) for f in report.findings if f.rule_id.startswith("SEC-SECRET")]
    assert not leaks, leaks


def test_sarif_has_a_result_per_finding(vuln_report):
    sarif = render_sarif(vuln_report)
    assert len(sarif["runs"][0]["results"]) == len(vuln_report.findings)
