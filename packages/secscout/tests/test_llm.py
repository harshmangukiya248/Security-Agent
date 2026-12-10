from __future__ import annotations

from pathlib import Path

import pytest

import secscout
from secscout import llm
from secscout.llm import (
    ALLOWED_TOOLS,
    SKILLS,
    apply_triage,
    build_options_kwargs,
    find_skills_dir,
    triage_findings,
)

REPO_SKILLS = Path(__file__).resolve().parents[3] / "skills" / "security"


def test_options_are_locked_down_and_load_the_skills_plugin():
    root = Path("/some/untrusted/repo")
    kw = build_options_kwargs(root, REPO_SKILLS)
    assert kw["setting_sources"] == []  # never load the scanned repo's settings
    assert kw["permission_mode"] == "dontAsk"
    assert kw["allowed_tools"] == ["Read", "Grep", "Glob", "Skill"] == ALLOWED_TOOLS
    assert kw["tools"] == ALLOWED_TOOLS
    assert {"Bash", "Write", "Edit"} <= set(kw["disallowed_tools"])
    assert kw["plugins"] == [{"type": "local", "path": str(REPO_SKILLS)}]
    assert kw["skills"] == [
        "bc-security:secure-code-review", "bc-security:threat-modeling",
        "bc-security:authn-authz-review", "bc-security:triage-and-report",
    ] == SKILLS
    assert "UNTRUSTED" in kw["system_prompt"]
    assert kw["output_format"]["type"] == "json_schema"


def test_options_without_skills_dir_omit_plugins():
    kw = build_options_kwargs(Path("/x"), None)
    assert "plugins" not in kw and "skills" not in kw
    assert kw["setting_sources"] == [] and kw["permission_mode"] == "dontAsk"


def test_sdk_accepts_these_options():
    sdk = pytest.importorskip("claude_agent_sdk")
    opts = sdk.ClaudeAgentOptions(**build_options_kwargs(Path("."), REPO_SKILLS))
    assert opts.skills == SKILLS and opts.setting_sources == [] and opts.permission_mode == "dontAsk"


def test_skills_dir_lookup(monkeypatch, tmp_path):
    monkeypatch.delenv("SECSCOUT_SKILLS_DIR", raising=False)
    assert find_skills_dir() == REPO_SKILLS  # relative to the repo layout
    plugin = tmp_path / "custom"
    (plugin / ".claude-plugin").mkdir(parents=True)
    (plugin / ".claude-plugin" / "plugin.json").write_text('{"name": "bc-security"}', encoding="utf-8")
    monkeypatch.setenv("SECSCOUT_SKILLS_DIR", str(plugin))
    assert find_skills_dir() == plugin
    monkeypatch.setenv("SECSCOUT_SKILLS_DIR", str(tmp_path / "missing"))
    assert find_skills_dir() == REPO_SKILLS  # falls back when the override is not a plugin


def test_every_declared_skill_exists_in_the_plugin():
    import json

    manifest = json.loads((REPO_SKILLS / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["name"] == "bc-security"
    for qualified in SKILLS:
        name = qualified.split(":", 1)[1]
        text = (REPO_SKILLS / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
        assert text.startswith("---") and f"name: {name}" in text


def _findings(samples):
    report = secscout.scan(samples["vuln"], online=False)
    return report.findings


def test_triage_applies_verdicts_without_removing_findings(samples):
    findings = _findings(samples)
    target = next(f for f in findings if f.rule_id == "SEC-SAST-EVAL")
    other = next(f for f in findings if f.rule_id == "SEC-SAST-SQLI")
    before = len(findings)
    seen: dict = {}

    def runner(prompt, root, kwargs):
        seen["prompt"], seen["kwargs"] = prompt, kwargs
        return {
            "verdicts": [
                {"id": target.id, "verdict": "false_positive", "reason": "eval only runs a constant"},
                {"id": other.id, "verdict": "true_positive", "reason": "user input reaches SQL"},
                {"id": "SEC-NOPE-999", "verdict": "false_positive", "reason": "unknown id ignored"},
            ],
            "additional": [
                {"path": "src/db.py", "line": 2, "severity": "Medium", "title": "extra", "description": "d"},
                {"path": "../../etc/passwd", "line": 1, "severity": "High", "title": "traversal", "description": "d"},
                {"path": "missing.py", "line": 1, "severity": "Low", "title": "ghost", "description": "d"},
            ],
        }

    extra, notes, skipped = triage_findings(samples["vuln"], findings, runner)
    assert skipped is None and len(findings) == before
    assert target.confidence == "low" and "probable false positive" in target.description
    assert target.severity == "High"  # never silently downgraded or removed
    assert other.confidence == "high"
    assert [f.title for f in extra] == ["extra"] and extra[0].status == "suspected"
    assert any("triaged" in n for n in notes)
    assert seen["kwargs"]["setting_sources"] == [] and "SEC-SAST-EVAL" in seen["prompt"]


def test_triage_prompt_never_contains_raw_secrets(samples):
    findings = _findings(samples)
    prompts: list[str] = []
    triage_findings(samples["vuln"], findings, lambda p, r, k: prompts.append(p) or {"verdicts": []})
    for needle in ("AK" + "IA" + "QWERTY12" + "ASDFGH34", "4eC39HqLyjWDarjtT1zdp7dc", "q7Zr2kPd9X" + "vB4mTn8LwS1cYf"):
        assert needle not in prompts[0]


def test_triage_failures_never_break_a_scan(samples):
    findings = _findings(samples)

    def no_sdk(*a):
        raise ImportError("no sdk")

    _, _, reason = triage_findings(samples["vuln"], findings, no_sdk)
    assert "claude-agent-sdk not installed" in reason

    def explode(*a):
        raise RuntimeError("auth failed")

    _, _, reason = triage_findings(samples["vuln"], findings, explode)
    assert "unavailable" in reason and "auth failed" in reason
    _, _, reason = triage_findings(samples["vuln"], findings, lambda *a: None)
    assert "no structured result" in reason
    assert triage_findings(samples["vuln"], [], lambda *a: {})[2]


def test_engine_llm_flag_adds_triage_module_and_survives_failure(samples, monkeypatch):
    def fail(root, findings, runner=None):
        return [], ["note"], "LLM triage unavailable: test"

    monkeypatch.setattr(llm, "triage_findings", fail)
    report = secscout.scan(samples["vuln"], online=False, llm=True)
    tri = next(m for m in report.modules if m.module == "llm-triage")
    assert not tri.ran and not tri.errored and tri.skipped_reason.startswith("LLM triage unavailable")
    assert report.exit_code == 1  # a skipped triage is not an incomplete scan
    plain = secscout.scan(samples["vuln"], online=False)
    assert not any(m.module == "llm-triage" for m in plain.modules)


def test_engine_adds_additional_findings_from_triage(samples, monkeypatch):
    from secscout.common import make_finding

    extra = make_finding(module="llm-triage", rule_id="SEC-LLM-TRIAGE-ADDITIONAL", severity="High",
                         title="found by review", path="src/db.py", line=2, evidence="x",
                         confidence="low", discriminator="t")  # fmt: skip
    monkeypatch.setattr(llm, "triage_findings", lambda root, findings, runner=None: ([extra], [], None))
    report = secscout.scan(samples["vuln"], online=False, llm=True)
    assert any(f.rule_id == "SEC-LLM-TRIAGE-ADDITIONAL" and f.id for f in report.findings)


def test_apply_triage_ignores_garbage(samples):
    findings = _findings(samples)
    fp, tp, extra = apply_triage(findings, {"verdicts": [{"id": None}], "additional": [{"bad": 1}, "x"]}, samples["vuln"])
    assert (fp, tp, extra) == (0, 0, [])
