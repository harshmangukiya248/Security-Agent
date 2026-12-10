"""Report rendering: JSON, Markdown and SARIF 2.1.0."""

from __future__ import annotations

from pathlib import Path

from secscout.models import SEVERITIES, Finding, ScanReport

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
FORMATS = ("md", "json", "sarif")
_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}


def _esc(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render_json(report: ScanReport) -> str:
    return report.model_dump_json(indent=2)


def render_markdown(report: ScanReport) -> str:
    from secscout import __version__

    lines = [f"# Security report: {report.target}", ""]
    gate = "PASSED" if report.gate.passed else "FAILED"
    status = "INCOMPLETE (a module crashed)" if report.incomplete else "complete"
    lines += [
        f"- Gate: **{gate}** {('(' + '; '.join(report.gate.reasons) + ')') if report.gate.reasons else ''}".rstrip(),
        f"- Scan: {status}; exit code {report.exit_code}",
        f"- Started {report.started_at.isoformat()} - finished {report.finished_at.isoformat()} (secscout {__version__})",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    lines += [f"| {s} | {report.counts.get(s, 0)} |" for s in SEVERITIES]
    lines += [f"| Suppressed | {len(report.suppressed)} |", ""]
    p = report.profile
    lines += [
        "## Project profile",
        "",
        f"- Languages: {', '.join(p.languages) or '-'}",
        f"- Frameworks: {', '.join(p.frameworks) or '-'}",
        f"- Package managers: {', '.join(p.package_managers) or '-'}",
        f"- Containers: {len(p.containers)}; IaC: {', '.join(p.iac) or '-'}; CI: {', '.join(p.ci) or '-'}",
        f"- Datastores: {', '.join(p.datastores) or '-'}; auth libraries: {', '.join(p.auth_libs) or '-'}",
        f"- LLM usage: {'yes (' + ', '.join(p.llm_libs) + ')' if p.llm_usage else 'no'}; public exposure: {'yes' if p.public_exposure else 'no'}",
        f"- Profiles applied: {', '.join(p.profiles) or '-'}; files scanned: {p.file_count}",
        "",
        "## Modules",
        "",
        "| Module | Result | Findings | Duration | Notes |",
        "|---|---|---|---|---|",
    ]
    for m in report.modules:
        if m.errored:
            res = "CRASHED"
        elif not m.ran:
            res = "skipped"
        else:
            res = "ran"
        note = m.error or m.skipped_reason or "; ".join(m.notes)
        lines.append(f"| {m.module} | {res} | {len(m.findings)} | {m.duration_ms} ms | {_esc(note)} |")
    lines.append("")
    if report.notes:
        lines += ["## Notes", ""] + [f"- {_esc(n)}" for n in report.notes] + [""]
    lines += ["## Findings", ""]
    if not report.findings:
        lines += ["No unsuppressed findings.", ""]
    for sev in SEVERITIES:
        group = [f for f in report.findings if f.severity == sev]
        if not group:
            continue
        lines += [f"### {sev} ({len(group)})", ""]
        for f in group:
            lines += _finding_md(f)
    if report.suppressed:
        lines += ["## Suppressed", ""]
        lines += [f"- `{f.id}` {_esc(f.title)} ({f.target})" for f in report.suppressed] + [""]
    return "\n".join(lines).rstrip() + "\n"


def _finding_md(f: Finding) -> list[str]:
    meta = [f"rule `{f.rule_id}`", f"{f.status}", f"confidence {f.confidence}"]
    if f.cwe:
        meta.append(f.cwe)
    if f.owasp:
        meta.append(f.owasp)
    out = [f"#### `{f.id}` {f.title}", "", f"- Target: `{f.target}`", f"- {'; '.join(meta)}"]
    if f.description:
        out.append(f"- {f.description}")
    if f.evidence:
        out += ["", "```text", f.evidence, "```"]
    if f.reproduction:
        out += ["", f"Reproduce: `{f.reproduction}`"]
    if f.remediation:
        out += ["", f"**Fix:** {f.remediation}"]
    out.append("")
    return out


def _parse_target(target: str) -> tuple[str, int | None]:
    head, sep, tail = target.rpartition(":")
    if sep and tail.isdigit():
        return head, int(tail)
    return target, None


def render_sarif(report: ScanReport) -> dict:
    from secscout import __version__

    all_findings = report.findings + report.suppressed
    rules: list[dict] = []
    index: dict[str, int] = {}
    for f in all_findings:
        if f.rule_id in index:
            continue
        index[f.rule_id] = len(rules)
        tags = [t for t in (f.cwe, f.owasp) if t]
        rules.append(
            {
                "id": f.rule_id,
                "name": f.rule_id.replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": f.title[:200]},
                "defaultConfiguration": {"level": _LEVEL[f.severity]},
                "help": {"text": f.remediation or "See the finding description."},
                "properties": {"tags": tags},
            }
        )
    suppressed_ids = {f.id for f in report.suppressed}
    results = []
    for f in all_findings:
        path, line = _parse_target(f.target)
        region = {"startLine": line} if line else {}
        loc: dict = {"physicalLocation": {"artifactLocation": {"uri": path or "."}}}
        if region:
            loc["physicalLocation"]["region"] = region
        result = {
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": _LEVEL[f.severity],
            "message": {"text": f"{f.title}. {f.description}".strip()[:1000]},
            "locations": [loc],
            "partialFingerprints": {"secscout/v1": f.fingerprint},
            "properties": {
                "severity": f.severity,
                "status": f.status,
                "confidence": f.confidence,
                "findingId": f.id,
            },
        }
        if f.id in suppressed_ids:
            result["suppressions"] = [{"kind": "external"}]
        results.append(result)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secscout",
                        "version": __version__,
                        "informationUri": "https://example.invalid/secscout",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": not report.incomplete, "exitCode": report.exit_code}],
            }
        ],
    }


def write_reports(report: ScanReport, out_dir: str | Path, formats: tuple[str, ...] = FORMATS) -> list[Path]:
    import json

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for fmt in formats:
        if fmt == "md":
            p, body = out / "security-report.md", render_markdown(report)
        elif fmt == "json":
            p, body = out / "security-report.json", render_json(report)
        elif fmt == "sarif":
            p, body = out / "security-report.sarif", json.dumps(render_sarif(report), indent=2)
        else:
            raise ValueError(f"unknown format {fmt!r}; choose from {FORMATS}")
        p.write_text(body, encoding="utf-8")
        written.append(p)
    return written
