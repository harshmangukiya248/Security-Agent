"""Scan orchestration: profile, run modules in isolation, apply policy, write reports."""

from __future__ import annotations

import datetime as dt
import time
from pathlib import Path

from opentelemetry import trace

from secscout import gitutil
from secscout import llm as llm_mod
from secscout.context import ScanContext
from secscout.models import SEVERITIES, SEVERITY_RANK, Finding, ModuleResult, ScanReport
from secscout.modules import MODULE_ORDER, REGISTRY
from secscout.modules.base import ModuleOutput
from secscout.policy import Policy, load_policy
from secscout.profiler import build_profile
from secscout.profiles import PROFILES
from secscout.redact import redact_text
from secscout.report import FORMATS, write_reports
from secscout.scope import DEFAULT_ALLOW_HOSTS, check_scope
from secscout.walk import iter_files

_tracer = trace.get_tracer("secscout")

# A profile finding replaces the generic finding for the same target.
SUPERSEDES = {
    "SEC-PF-SERVICE-ROLE-CLIENT": "SEC-CFG-CLIENT-SERVICE-ROLE",
    "SEC-PF-NEXT-PUBLIC-SECRET": "SEC-CFG-NEXT-PUBLIC-SECRET",
}


def _run_module(name: str, fn, ctx: ScanContext) -> ModuleResult:
    t0 = time.perf_counter()
    with _tracer.start_as_current_span(f"secscout.module.{name}") as span:
        span.set_attribute("secscout.module", name)
        try:
            out: ModuleOutput = fn(ctx)
        except Exception as exc:  # a crashing module must never hide the others
            msg = redact_text(f"{type(exc).__name__}: {exc}")[:300]
            span.set_attribute("secscout.errored", True)
            span.set_attribute("secscout.error", msg)
            return ModuleResult(
                module=name, ran=False, errored=True, error=msg,
                duration_ms=int((time.perf_counter() - t0) * 1000),
            )  # fmt: skip
        span.set_attribute("secscout.findings", len(out.findings))
        span.set_attribute("secscout.skipped", out.skipped_reason or "")
        return ModuleResult(
            module=name,
            ran=out.skipped_reason is None,
            skipped_reason=out.skipped_reason,
            notes=out.notes,
            findings=out.findings,
            duration_ms=int((time.perf_counter() - t0) * 1000),
        )


def _assign_ids(findings: list[Finding]) -> None:
    counters: dict[str, int] = {}
    for f in findings:
        counters[f.rule_id] = counters.get(f.rule_id, 0) + 1
        f.id = f"{f.rule_id}-{counters[f.rule_id]:03d}"


def _sort_key(f: Finding) -> tuple:
    return (SEVERITY_RANK[f.severity], f.rule_id, f.target, f.fingerprint)


def _supersede(findings: list[Finding]) -> list[Finding]:
    drop = {(old, f.target) for f in findings if (old := SUPERSEDES.get(f.rule_id))}
    return [f for f in findings if (f.rule_id, f.target) not in drop]


def scan(
    path: str | Path,
    *,
    profiles: list[str] | None = None,
    policy_path: str | Path | None = None,
    url: str | None = None,
    allow_hosts: tuple[str, ...] | list[str] = DEFAULT_ALLOW_HOSTS,
    llm: bool = False,  # noqa: A002 - public keyword
    out_dir: str | Path | None = None,
    online: bool = True,
    formats: tuple[str, ...] = FORMATS,
) -> ScanReport:
    """Scan a project directory. Raises ScopeViolation for an out-of-scope `url`."""
    root = Path(path).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    if url:
        check_scope(url, tuple(allow_hosts))
    forced: set[str] | None = None
    if profiles is not None:
        forced = set(profiles)
        unknown = forced - set(PROFILES)
        if unknown:
            raise ValueError(f"unknown profile(s) {sorted(unknown)}; available: {sorted(PROFILES)}")
    if policy_path is None and (root / ".secscout.yml").is_file():
        policy_path = root / ".secscout.yml"
    policy: Policy = load_policy(policy_path)

    started = dt.datetime.now(dt.UTC)
    with _tracer.start_as_current_span("secscout.scan") as root_span:
        root_span.set_attribute("secscout.target", root.name)
        ctx = ScanContext(
            root=root, files=iter_files(root), online=online, url=url,
            allow_hosts=tuple(allow_hosts), llm=llm,
        )  # fmt: skip
        ctx.is_git = gitutil.is_git_repo(root)
        ctx.tracked = gitutil.tracked_files(root) if ctx.is_git else None
        ctx.profile = build_profile(ctx)
        active = [
            p for p in PROFILES.values()
            if (forced is not None and p.name in forced)
            or (forced is None and p.detect(ctx.profile, ctx))
        ]  # fmt: skip
        ctx.profile.profiles = [p.name for p in active]

        modules: list[ModuleResult] = []
        for name in MODULE_ORDER:
            modules.append(_run_module(name, REGISTRY[name], ctx))
        for p in active:
            modules.append(_run_module(f"profile:{p.name}", p.check, ctx))

        findings = _supersede([f for m in modules for f in m.findings])
        findings.sort(key=_sort_key)
        _assign_ids(findings)

        if ctx.llm:
            extra, notes, skipped = _triage(root, findings)
            modules.append(
                ModuleResult(module="llm-triage", ran=skipped is None, skipped_reason=skipped,
                             notes=notes, findings=extra)
            )  # fmt: skip
            if extra:
                findings = sorted(findings + extra, key=_sort_key)
                _assign_ids(findings)

        kept, suppressed, warnings = policy.apply(findings)
        counts = {s: sum(1 for f in kept if f.severity == s) for s in SEVERITIES}
        counts["total"] = len(kept)
        incomplete = any(m.errored for m in modules)
        report = ScanReport(
            target=str(root), started_at=started, finished_at=dt.datetime.now(dt.UTC),
            profile=ctx.profile, modules=modules, findings=kept, suppressed=suppressed,
            counts=counts, gate=policy.evaluate(kept), incomplete=incomplete, notes=warnings,
        )  # fmt: skip
        root_span.set_attribute("secscout.findings", len(kept))
        root_span.set_attribute("secscout.exit_code", report.exit_code)
    if out_dir is not None:
        write_reports(report, out_dir, formats)
    return report


def _triage(root: Path, findings: list[Finding]):
    return llm_mod.triage_findings(root, findings)
