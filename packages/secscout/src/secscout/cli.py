"""Command line: `secscout scan <path>`. Exit codes: 0 clean, 1 gate failed, 2 incomplete/error."""

from __future__ import annotations

import argparse
import sys

from secscout import __version__
from secscout.engine import scan
from secscout.models import SEVERITIES, ScanReport
from secscout.profiles import PROFILES
from secscout.report import FORMATS, render_json, render_markdown, render_sarif, write_reports
from secscout.scope import DEFAULT_ALLOW_HOSTS, ScopeViolation


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secscout", description="Security scanner for any project.")
    p.add_argument("--version", action="version", version=f"secscout {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan a project directory")
    s.add_argument("path", help="project directory")
    s.add_argument("--url", help="opt in to dynamic checks against this URL (host must be allowed)")
    s.add_argument("--allow-host", action="append", default=[], metavar="HOST",
                   help=f"host allowed for dynamic checks (repeatable; default {', '.join(DEFAULT_ALLOW_HOSTS)})")  # fmt: skip
    s.add_argument("--out", help="directory for security-report.{md,json,sarif}")
    s.add_argument("--policy", help="policy file (default: <path>/.secscout.yml if present)")
    s.add_argument("--profile", action="append", default=None, metavar="NAME",
                   help=f"force a project profile (repeatable). Available: {', '.join(PROFILES)}")  # fmt: skip
    s.add_argument("--llm", action="store_true", help="add read-only LLM triage (needs claude-agent-sdk)")
    s.add_argument("--offline", action="store_true", help="never use the network")
    s.add_argument("--format", default="md,json,sarif", help="comma list of: md,json,sarif")
    return p


def _summary(report: ScanReport) -> str:
    counts = ", ".join(f"{s} {report.counts.get(s, 0)}" for s in SEVERITIES)
    gate = "PASSED" if report.gate.passed else "FAILED (" + "; ".join(report.gate.reasons) + ")"
    lines = [f"secscout: {report.target}", f"  findings: {counts}; suppressed {len(report.suppressed)}", f"  gate: {gate}"]
    for m in report.modules:
        if m.errored:
            lines.append(f"  module {m.module}: CRASHED - {m.error}")
        elif not m.ran:
            lines.append(f"  module {m.module}: skipped - {m.skipped_reason}")
    if report.incomplete:
        lines.append("  scan INCOMPLETE: at least one module crashed")
    lines.append(f"  exit code {report.exit_code}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    args = _parser().parse_args(argv)
    formats = tuple(f.strip() for f in args.format.split(",") if f.strip())
    bad = [f for f in formats if f not in FORMATS]
    if bad:
        print(f"error: unknown format(s) {bad}; choose from {list(FORMATS)}", file=sys.stderr)
        return 2
    allow = tuple(args.allow_host) or DEFAULT_ALLOW_HOSTS
    try:
        report = scan(
            args.path, profiles=args.profile, policy_path=args.policy, url=args.url,
            allow_hosts=allow, llm=args.llm, out_dir=args.out, online=not args.offline,
            formats=formats,
        )  # fmt: skip
    except ScopeViolation as exc:
        print(f"error: scope violation: {exc}", file=sys.stderr)
        return 2
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.out:
        paths = write_reports(report, args.out, formats)
        print(_summary(report))
        for path in paths:
            print(f"  wrote {path}")
    else:
        first = formats[0] if formats else "md"
        if first == "json":
            print(render_json(report))
        elif first == "sarif":
            import json

            print(json.dumps(render_sarif(report), indent=2))
        else:
            print(render_markdown(report))
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
