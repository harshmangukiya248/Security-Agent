"""Security stage: runs secscout and gates on NEW Critical/High findings (baseline-aware)."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from buildcrew.config import SecurityCfg
from buildcrew.contracts import GateResult


def default_scan_fn() -> Callable[..., Any]:
    from secscout import scan

    return scan


def run_scan(
    cfg: SecurityCfg, worktree: Path, out_dir: Path, *, llm: bool | None = None,
    scan_fn: Callable[..., Any] | None = None,
) -> Any:
    """Blocking call (run via asyncio.to_thread). `llm=False` is used for the cheap baseline scan."""
    fn = scan_fn or default_scan_fn()
    return fn(
        worktree,
        policy_path=cfg.policy_path,
        url=cfg.url,
        allow_hosts=tuple(cfg.allow_hosts),
        llm=cfg.llm if llm is None else llm,
        out_dir=out_dir,
        online=cfg.online,
    )


def fingerprints(report: Any) -> set[str]:
    return {f.fingerprint for f in report.findings if f.fingerprint}


def blocking_findings(report: Any, cfg: SecurityCfg, baseline: set[str] | None) -> list[Any]:
    fail_on = set(cfg.fail_on)
    out = [f for f in report.findings if f.severity in fail_on]
    if cfg.gate_mode == "new_only" and baseline is not None:
        out = [f for f in out if f.fingerprint not in baseline]
    return out


def gate_security(report: Any, cfg: SecurityCfg, baseline: set[str] | None) -> GateResult:
    blocking = blocking_findings(report, cfg, baseline)
    reasons: list[str] = []
    if report.incomplete:
        crashed = [m.module for m in report.modules if getattr(m, "errored", False)]
        reasons.append("scan incomplete (module(s) crashed: " + ", ".join(crashed or ["unknown"]) + ")")
    for f in blocking[:20]:
        reasons.append(f"[{f.severity}] {f.rule_id or f.id} {f.target or ''}: {f.title}")
    pre_existing = 0
    if baseline is not None:
        pre_existing = sum(1 for f in report.findings if f.severity in set(cfg.fail_on) and f.fingerprint in baseline)
    return GateResult(
        name="security",
        passed=not reasons,
        reasons=reasons,
        metrics={
            "counts": dict(report.counts), "blocking": len(blocking), "pre_existing_blocking": pre_existing,
            "incomplete": bool(report.incomplete), "gate_mode": cfg.gate_mode,
        },
    )


def feedback_text(report: Any, cfg: SecurityCfg, baseline: set[str] | None) -> str:
    lines = ["The Security agent found NEW issues you must fix in production code (do not suppress or hide them):"]
    for f in blocking_findings(report, cfg, baseline):
        lines += [
            f"- [{f.severity}] {f.rule_id or f.id} at {f.target or 'n/a'}: {f.title}",
            f"  why: {(f.description or '')[:400]}",
            f"  fix: {(f.remediation or 'see rule documentation')[:400]}",
        ]
    return "\n".join(lines)
