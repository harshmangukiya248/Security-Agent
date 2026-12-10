from __future__ import annotations

import shutil
import urllib.request

import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

import secscout
from secscout import cli
from secscout.modules import REGISTRY, deps
from secscout.profiles import PROFILES

from .conftest import write_tree

FAKE_TOKEN = "gh" + "p_" + "Zk3Qp9Xw2LmN7vB4tR8yD1fG6hJ5sA0cEuIo"


def test_module_crash_is_isolated_and_gives_exit_code_2(samples, monkeypatch):
    def boom(ctx):
        raise RuntimeError(f"exploded while holding {FAKE_TOKEN}")

    monkeypatch.setitem(REGISTRY, "sast", boom)
    report = secscout.scan(samples["clean"], online=False)
    sast = next(m for m in report.modules if m.module == "sast")
    assert sast.errored and not sast.ran and "exploded" in sast.error
    assert FAKE_TOKEN not in sast.error  # crash text is redacted
    assert report.incomplete and report.exit_code == 2
    # other modules still produced results
    assert next(m for m in report.modules if m.module == "secrets").ran
    assert next(m for m in report.modules if m.module == "iac").ran


def test_crash_on_vulnerable_project_still_exit_2_not_1(samples, monkeypatch):
    monkeypatch.setitem(REGISTRY, "deps", lambda ctx: 1 / 0)
    report = secscout.scan(samples["vuln"], online=False)
    assert not report.gate.passed and report.exit_code == 2


def test_cli_exit_codes_and_output_files(samples, tmp_path, capsys):
    assert cli.main(["scan", str(samples["clean"]), "--offline", "--out", str(tmp_path / "ok")]) == 0
    out = capsys.readouterr().out
    assert "gate: PASSED" in out and "security-report.sarif" in out
    assert {p.name for p in (tmp_path / "ok").iterdir()} == {
        "security-report.md", "security-report.json", "security-report.sarif",
    }
    assert cli.main(["scan", str(samples["vuln"]), "--offline", "--format", "json"]) == 1
    assert '"exit_code": 1' in capsys.readouterr().out
    assert cli.main(["scan", str(tmp_path / "nope"), "--offline"]) == 2
    assert "not a directory" in capsys.readouterr().err
    assert cli.main(["scan", str(samples["clean"]), "--format", "pdf"]) == 2
    assert cli.main(["scan", str(samples["clean"]), "--profile", "nonexistent", "--offline"]) == 2


def test_cli_format_selection(samples, tmp_path):
    assert cli.main(["scan", str(samples["clean"]), "--offline", "--out", str(tmp_path), "--format", "md"]) == 0
    assert [p.name for p in tmp_path.iterdir()] == ["security-report.md"]


def test_cli_exit_2_when_a_module_crashes(samples, monkeypatch):
    monkeypatch.setitem(REGISTRY, "iac", lambda ctx: (_ for _ in ()).throw(ValueError("bad")))
    assert cli.main(["scan", str(samples["clean"]), "--offline"]) == 2


def test_offline_never_touches_the_network(samples, monkeypatch):
    def forbidden(*a, **k):
        raise AssertionError("network used in offline mode")

    monkeypatch.setattr(deps, "_http_json", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    report = secscout.scan(samples["vuln"], online=False)
    d = next(m for m in report.modules if m.module == "deps")
    assert d.ran and any("offline" in n for n in d.notes)
    # the built-in table still finds the planted vulnerable dependencies
    rules = {f.rule_id for f in d.findings}
    assert {"SEC-DEP-NPM", "SEC-DEP-PYPI"} <= rules


def test_online_with_unreachable_osv_degrades_gracefully(samples, monkeypatch):
    monkeypatch.setattr(deps.shutil, "which", lambda name: None)

    def unreachable(*a, **k):
        raise OSError("network is down")

    monkeypatch.setattr(deps, "_http_json", unreachable)
    report = secscout.scan(samples["vuln"], online=True)
    d = next(m for m in report.modules if m.module == "deps")
    assert d.ran and not d.errored
    assert any("OSV unreachable" in n for n in d.notes)
    assert d.findings  # built-in findings survive


def test_profile_detection_auto_and_forced(samples, tmp_path):
    assert set(PROFILES) == {"pillarforge"}
    assert secscout.scan(samples["clean"], online=False).profile.profiles == []
    forced = secscout.scan(samples["clean"], online=False, profiles=["pillarforge"])
    assert forced.profile.profiles == ["pillarforge"]
    assert any(m.module == "profile:pillarforge" for m in forced.modules)
    assert secscout.scan(samples["clean"], online=False, profiles=[]).profile.profiles == []
    with pytest.raises(ValueError, match="unknown profile"):
        secscout.scan(samples["clean"], online=False, profiles=["nope"])
    pf = write_tree(tmp_path / "pf", {"package.json": '{"name": "pillarforge", "dependencies": {"next": "15.2.4"}}\n'})
    assert secscout.scan(pf, online=False).profile.profiles == ["pillarforge"]
    migr = write_tree(tmp_path / "pf2", {
        "package.json": '{"name": "x", "dependencies": {"next": "15.2.4"}}\n',
        "supabase/migrations/001.sql": "create table public.a (id int);\n",
    })
    assert secscout.scan(migr, online=False).profile.profiles == ["pillarforge"]


def test_pillarforge_profile_checks(tmp_path):
    root = write_tree(tmp_path / "pf", {
        "package.json": '{"name": "pillarforge", "dependencies": {"next": "15.2.4"}}\n',
        "supabase/migrations/001.sql": (
            "-- comment: create table public.ignored (id int);\n"
            "create table public.projects (id uuid);\n"
            "alter table public.projects enable row level security;\n"
            'create policy "members read" on public.projects for select using (true);\n'
            "create table public.notes (id uuid);\n"
            "create table public.audit (id uuid);\n"
            "alter table public.audit enable row level security;\n"
            "create table auth.users_extra (id uuid);\n"
            "create or replace function public.bad() returns void language plpgsql security definer as $$ begin null; end; $$;\n"
            "create or replace function public.good() returns void language plpgsql security definer set search_path = '' as $$ begin null; end; $$;\n"
            "create or replace function public.tail() returns void language plpgsql as $$ begin null; end; $$ security definer set search_path = public;\n"
        ),
        "app/api/v1/items/route.ts": (
            "import { createServiceClient } from '@/lib/supabase/admin';\n"
            "export async function GET() { const s = createServiceClient(); return Response.json(await s.from('items').select()); }\n"
        ),
        "app/api/v1/safe/route.ts": (
            "import { resolveAuthContext } from '@/lib/auth/context';\n"
            "export async function GET(req: Request) { await resolveAuthContext(req); return Response.json({}); }\n"
        ),
        "app/api/v1/health/route.ts": "export async function GET() { return Response.json({ ok: true }); }\n",
        "components/Admin.tsx": (
            '"use client";\nimport { createServiceClient } from "@/lib/supabase/admin";\nexport const A = () => null;\n'
        ),
        ".env.example": "NEXT_PUBLIC_TRACING_KEY=\n",
    })
    report = secscout.scan(root, online=False)
    by_rule: dict[str, list] = {}
    for f in report.findings:
        by_rule.setdefault(f.rule_id, []).append(f)
    assert [f.title for f in by_rule["SEC-PF-RLS-DISABLED"]] == ["Table public.notes has no row level security"]
    assert [f.title for f in by_rule["SEC-PF-RLS-NO-POLICY"]] == ["Table public.audit has RLS enabled but no policy"]
    assert [f.title.split()[3] for f in by_rule["SEC-PF-DEFINER-SEARCH-PATH"]] == ["public.bad"]
    routes = by_rule["SEC-PF-ROUTE-NO-AUTH"]
    assert [f.path for f in routes] == ["app/api/v1/items/route.ts"] and routes[0].severity == "High"
    assert by_rule["SEC-PF-SERVICE-ROLE-CLIENT"][0].severity == "Critical"
    # the profile finding supersedes the generic one for the same location
    assert "SEC-CFG-CLIENT-SERVICE-ROLE" not in by_rule
    pub = by_rule["SEC-PF-NEXT-PUBLIC-SECRET"]  # PillarForge-specific names, incl. env example files
    assert [f.path for f in pub] == [".env.example"]


def test_spans_are_emitted_per_module(samples):
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    secscout.scan(samples["clean"], online=False)
    spans = exporter.get_finished_spans()
    names = {s.name for s in spans}
    assert "secscout.scan" in names
    for m in ("secrets", "deps", "sast", "iac", "config", "llm", "dynamic"):
        assert f"secscout.module.{m}" in names
    mod = next(s for s in spans if s.name == "secscout.module.secrets")
    assert mod.attributes["secscout.module"] == "secrets"
    assert mod.attributes["secscout.findings"] == 0
    dyn = next(s for s in spans if s.name == "secscout.module.dynamic")
    assert dyn.attributes["secscout.skipped"]
    root = next(s for s in spans if s.name == "secscout.scan")
    assert all(s.parent is not None and s.parent.span_id == root.context.span_id
               for s in spans if s.name.startswith("secscout.module."))


def test_non_git_directory_scans_fine(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))  # ignore any parent repository
    root = write_tree(tmp_path / "plain", {"a.py": "print('hi')\n"})
    report = secscout.scan(root, online=False)
    secrets = next(m for m in report.modules if m.module == "secrets")
    assert any("not a git repository" in n for n in secrets.notes)
    assert report.exit_code == 0


def test_walker_skips_vendored_binary_large_and_outside_symlinks(tmp_path):
    from secscout.walk import iter_files

    root = write_tree(tmp_path / "proj", {
        "node_modules/x/index.js": "eval('1')\n",
        ".venv/lib/a.py": "eval('1')\n",
        "src/ok.py": "x = 1\n",
    })
    (root / "img.png").write_bytes(b"\x89PNG\r\n")
    (root / "blob.dat").write_bytes(b"abc\x00def")
    (root / "big.txt").write_text("a" * 1_100_000)
    outside = tmp_path / "outside.txt"
    outside.write_text("secret-ish")
    link = root / "link.txt"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        link = None
    rels = {f.rel for f in iter_files(root)}
    assert rels == {"src/ok.py"}
    assert link is None or "link.txt" not in rels


def test_git_dir_is_not_scanned_but_history_is(samples):
    if not shutil.which("git"):
        pytest.skip("git not available")
    from secscout.walk import iter_files

    assert not any(f.rel.startswith(".git/") for f in iter_files(samples["vuln"]))
