from __future__ import annotations

import datetime as dt
import json

import pytest

import secscout
from secscout.models import ScanReport
from secscout.policy import load_policy
from secscout.report import render_json, render_markdown, render_sarif, write_reports

TODAY = dt.datetime.now(dt.UTC).date()


def _policy(tmp_path, body: str):
    p = tmp_path / "policy.yml"
    p.write_text(body, encoding="utf-8")
    return p


def test_default_policy_fails_on_critical_and_high(vuln_report):
    assert vuln_report.gate.reasons
    assert any("Critical" in r or "High" in r for r in vuln_report.gate.reasons)


def test_suppress_by_fingerprint_with_owner_reason_expiry(samples, tmp_path):
    base = secscout.scan(samples["clean"], online=False)
    vuln = secscout.scan(samples["vuln"], online=False)
    target = next(f for f in vuln.findings if f.rule_id == "SEC-SAST-EVAL")
    future = (TODAY + dt.timedelta(days=30)).isoformat()
    policy = _policy(tmp_path, f"""
fail_on: [Critical, High]
suppressions:
  - fingerprint: {target.fingerprint}
    reason: accepted risk for test
    owner: sec-team
    expires: {future}
""")
    report = secscout.scan(samples["vuln"], online=False, policy_path=policy)
    assert all(f.fingerprint != target.fingerprint for f in report.findings)
    assert any(f.fingerprint == target.fingerprint for f in report.suppressed)
    assert len(report.findings) == len(vuln.findings) - 1
    assert base.exit_code == 0


def test_expired_and_incomplete_suppressions_are_ignored_and_reported(samples, tmp_path):
    vuln = secscout.scan(samples["vuln"], online=False)
    fp = next(f.fingerprint for f in vuln.findings if f.rule_id == "SEC-SAST-EVAL")
    past = (TODAY - dt.timedelta(days=1)).isoformat()
    future = (TODAY + dt.timedelta(days=5)).isoformat()
    policy = _policy(tmp_path, f"""
suppressions:
  - fingerprint: {fp}
    reason: old
    owner: me
    expires: {past}
  - rule_id: SEC-SAST-SHELL
    reason: no owner given
    expires: {future}
  - rule_id: SEC-SAST-CORS
    owner: me
    expires: {future}
  - rule_id: SEC-SAST-TLS-VERIFY
    reason: no expiry
    owner: me
""")
    report = secscout.scan(samples["vuln"], online=False, policy_path=policy)
    assert not report.suppressed
    assert len(report.findings) == len(vuln.findings)
    joined = " | ".join(report.notes)
    assert "expired" in joined and "missing owner" in joined and "missing reason" in joined and "expires" in joined


def test_suppress_by_rule_and_path_glob(samples, tmp_path):
    future = (TODAY + dt.timedelta(days=10)).isoformat()
    policy = _policy(tmp_path, f"""
suppressions:
  - rule_id: SEC-SAST-*
    path: nothing/*
    reason: wrong glob target
    owner: me
    expires: {future}
  - rule_id: SEC-SAST-CORS
    path: src/*
    reason: gateway adds CORS
    owner: me
    expires: {future}
""")
    report = secscout.scan(samples["vuln"], online=False, policy_path=policy)
    assert [f.rule_id for f in report.suppressed] == ["SEC-SAST-CORS"]


def test_fail_on_can_be_tightened_or_relaxed(samples, tmp_path):
    relaxed = secscout.scan(samples["vuln"], online=False, policy_path=_policy(tmp_path, "fail_on: []\n"))
    assert relaxed.gate.passed and relaxed.exit_code == 0
    strict = secscout.scan(samples["clean"], online=False, policy_path=_policy(tmp_path, "fail_on: [Critical, High, Medium, Low]\n"))
    assert strict.exit_code in (0, 1)


def test_invalid_policy_is_an_error(tmp_path):
    with pytest.raises(ValueError):
        load_policy(_policy(tmp_path, "fail_on: [Catastrophic]\n"))
    with pytest.raises(ValueError):
        load_policy(tmp_path / "missing.yml")


def test_policy_autodiscovery(samples, tmp_path):
    import shutil

    work = tmp_path / "proj"
    shutil.copytree(samples["clean"], work, ignore=shutil.ignore_patterns(".git"))
    (work / ".secscout.yml").write_text("fail_on: [Critical, High, Medium, Low, Info]\n", encoding="utf-8")
    secscout.scan(work, online=False)  # loads without error


def test_json_roundtrip(vuln_report):
    again = ScanReport.model_validate_json(render_json(vuln_report))
    assert again.exit_code == vuln_report.exit_code
    assert [f.fingerprint for f in again.findings] == [f.fingerprint for f in vuln_report.findings]
    assert json.loads(render_json(vuln_report))["exit_code"] == vuln_report.exit_code


def test_sarif_shape(vuln_report):
    sarif = render_sarif(vuln_report)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "secscout" and driver["rules"]
    rule_ids = [r["id"] for r in driver["rules"]]
    assert len(rule_ids) == len(set(rule_ids))
    for res in run["results"]:
        assert res["ruleId"] in rule_ids
        assert driver["rules"][res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"]
        assert "secscout/v1" in res["partialFingerprints"]
        if "region" in loc:
            assert loc["region"]["startLine"] >= 1
    assert run["invocations"][0]["executionSuccessful"] is True
    assert {r["level"] for r in run["results"]} >= {"error", "warning"}


def test_markdown_sections(vuln_report):
    md = render_markdown(vuln_report)
    for heading in ("# Security report", "## Summary", "## Project profile", "## Modules", "## Findings", "### Critical"):
        assert heading in md
    assert "FAILED" in md


def test_write_reports_creates_all_formats(vuln_report, tmp_path):
    paths = write_reports(vuln_report, tmp_path / "out")
    assert {p.name for p in paths} == {"security-report.md", "security-report.json", "security-report.sarif"}
    only_json = write_reports(vuln_report, tmp_path / "j", ("json",))
    assert [p.name for p in only_json] == ["security-report.json"]
    with pytest.raises(ValueError):
        write_reports(vuln_report, tmp_path / "x", ("pdf",))
