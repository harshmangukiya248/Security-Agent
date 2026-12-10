"""The skill plugins must be well-formed and every skill the code references must exist."""

import json
import re
from pathlib import Path

import pytest

from buildcrew.agents.stages import DEV_SKILLS, TEST_SKILLS

ROOT = Path(__file__).resolve().parents[1] / "skills"
SECURITY_SKILLS = [
    "secure-code-review", "secrets-and-config-hygiene", "threat-modeling", "authn-authz-review",
    "supply-chain-review", "iac-and-container-hardening", "llm-app-security", "safe-dynamic-testing",
    "triage-and-report",
]


def skills_of(plugin: str) -> dict[str, str]:
    return {p.parent.name: p.read_text(encoding="utf-8") for p in (ROOT / plugin / "skills").glob("*/SKILL.md")}


@pytest.mark.parametrize("plugin,prefix", [("dev", "bc-dev"), ("test", "bc-test"), ("security", "bc-security")])
def test_plugin_manifest(plugin: str, prefix: str) -> None:
    manifest = json.loads((ROOT / plugin / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["name"] == prefix and manifest["description"]


@pytest.mark.parametrize("plugin", ["dev", "test", "security"])
def test_every_skill_has_valid_frontmatter_and_substance(plugin: str) -> None:
    skills = skills_of(plugin)
    assert skills
    for name, text in skills.items():
        m = re.match(r"^---\nname: (.+)\ndescription: (.+)\n---\n", text)
        assert m, f"{plugin}/{name}: bad frontmatter"
        assert m.group(1).strip() == name, f"{plugin}/{name}: name must equal directory"
        assert m.group(2).lower().startswith("use "), f"{plugin}/{name}: description must say when to use it"
        assert len(text.splitlines()) >= 15, f"{plugin}/{name}: too thin"


def test_referenced_skills_exist() -> None:
    dev, qa, sec = skills_of("dev"), skills_of("test"), skills_of("security")
    assert {s.split(":")[1] for s in DEV_SKILLS} == set(dev) and all(s.startswith("bc-dev:") for s in DEV_SKILLS)
    assert {s.split(":")[1] for s in TEST_SKILLS} == set(qa) and all(s.startswith("bc-test:") for s in TEST_SKILLS)
    assert set(sec) == set(SECURITY_SKILLS)


def test_prompts_reference_real_skills() -> None:
    from buildcrew.agents.stages import load_prompt

    known = {f"bc-dev:{n}" for n in skills_of("dev")} | {f"bc-test:{n}" for n in skills_of("test")}
    for prompt in (load_prompt("dev"), load_prompt("test")):
        for ref in re.findall(r"`(bc-(?:dev|test):[a-z-]+)`", prompt):
            assert ref in known, ref
