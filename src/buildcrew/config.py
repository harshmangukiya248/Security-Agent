"""Configuration: crew.yaml (non-secret) + environment (secrets). Validated with pydantic."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field

SettingSource = Literal["user", "project", "local"]


class Budget(BaseModel):
    max_turns: int = Field(gt=0)
    max_usd: float = Field(gt=0)
    timeout_s: int = Field(gt=0)


class AgentStageCfg(BaseModel):
    model: str
    setting_sources: list[SettingSource] = Field(default_factory=list)
    budget: Budget


class SecurityCfg(BaseModel):
    model: str = "sonnet"
    setting_sources: list[SettingSource] = Field(default_factory=list)
    budget: Budget = Budget(max_turns=30, max_usd=2.0, timeout_s=1200)
    gate_mode: Literal["new_only", "all"] = "new_only"
    fail_on: list[str] = Field(default_factory=lambda: ["Critical", "High"])
    policy_path: str | None = None
    url: str | None = None
    allow_hosts: list[str] = Field(default_factory=lambda: ["localhost", "127.0.0.1", "::1"])
    llm: bool = True
    online: bool = True


class Retries(BaseModel):
    build: int = Field(default=2, ge=0)
    test_to_dev: int = Field(default=3, ge=0)
    security_to_dev: int = Field(default=2, ge=0)
    test_gaps: int = Field(default=1, ge=0)


class Gates(BaseModel):
    verify_commands: list[str] = Field(default_factory=list)
    test_command: str | None = None
    command_timeout_s: int = 900
    setup_commands: list[str] = Field(default_factory=list)


class TracingCfg(BaseModel):
    enabled: bool = True
    service_name: str = "buildcrew"
    environment: str = "development"
    max_attr_chars: int = 8000
    endpoint_env: str = "BUILDCREW_TRACE_ENDPOINT"
    key_env: str = "BUILDCREW_TRACING_KEY"


class CrewConfig(BaseModel):
    runs_dir: str = ""
    run_max_usd: float = 25.0
    dev: AgentStageCfg
    test: AgentStageCfg
    security: SecurityCfg = Field(default_factory=SecurityCfg)
    retries: Retries = Field(default_factory=Retries)
    gates: Gates = Field(default_factory=Gates)
    tracing: TracingCfg = Field(default_factory=TracingCfg)
    sandbox: bool = False

    def resolved_runs_dir(self) -> Path:
        return Path(self.runs_dir) if self.runs_dir else default_runs_dir()


def default_runs_dir() -> Path:
    base = (
        os.environ.get("LOCALAPPDATA")
        or os.environ.get("XDG_DATA_HOME")
        or str(Path.home() / ".local" / "share")
    )
    return Path(base) / "buildcrew" / "runs"


def _package_default() -> Path:
    return Path(__file__).with_name("default_crew.yaml")


def load_config(path: str | Path | None = None) -> CrewConfig:
    """Load config from `path`, else ./crew.yaml, else the packaged default."""
    candidates = [Path(path)] if path else [Path.cwd() / "crew.yaml", _package_default()]
    for candidate in candidates:
        if candidate.is_file():
            data = yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
            return CrewConfig.model_validate(data)
    raise FileNotFoundError(f"config not found: {path}")


def load_dotenv(path: str | Path) -> int:
    """Minimal .env loader. Never overrides real environment variables. Returns count loaded."""
    p = Path(path)
    if not p.is_file():
        return 0
    loaded = 0
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if key and value and key not in os.environ:
            os.environ[key] = value
            loaded += 1
    return loaded
