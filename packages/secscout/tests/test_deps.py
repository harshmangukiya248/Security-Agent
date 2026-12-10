from __future__ import annotations

import json

from secscout.context import ScanContext
from secscout.modules import deps
from secscout.modules.deps import (
    Advisory,
    Dep,
    advisory_matches,
    builtin_findings,
    collect,
    parse_go_mod,
    parse_npm_audit,
    parse_osv_scanner,
    parse_package_json,
    parse_package_lock,
    parse_pip_audit,
    parse_requirements,
    parse_toml_lock,
    parse_yarn_lock,
)
from secscout.walk import iter_files

from .conftest import write_tree


def test_version_ranges():
    adv = Advisory("npm", "x", "CVE-0", "High", "t", (("0", "4.17.19"), ("5.0.0", "5.2.1")))
    assert advisory_matches(adv, "4.17.15") == "4.17.19"
    assert advisory_matches(adv, "4.17.19") is None
    assert advisory_matches(adv, "5.1.0") == "5.2.1"
    assert advisory_matches(adv, "4.99.0") is None
    assert advisory_matches(adv, "5.2.1") is None


def test_builtin_table_flags_planted_versions_only():
    found, covered = builtin_findings([
        Dep("npm", "lodash", "4.17.15", "package.json"),
        Dep("npm", "lodash", "4.17.21", "other/package.json"),
        Dep("PyPI", "Requests", "2.19.0", "requirements.txt"),
        Dep("PyPI", "flask", "3.0.3", "requirements.txt"),
        Dep("npm", "next", "14.2.30", "package.json"),
        Dep("npm", "next", "14.0.0", "package.json"),
    ])
    titles = " ".join(f.title for f in found)
    assert "lodash 4.17.15" in titles and "4.17.21" not in titles
    assert "Requests 2.19.0" in titles and "flask" not in titles
    assert "next 14.0.0" in titles and "next 14.2.30" not in titles
    assert ("npm", "lodash", "4.17.15") in covered


def test_inexact_manifest_versions_are_suspected():
    dep = parse_package_json("package.json", '{"dependencies": {"lodash": "^4.17.15", "x": "latest", "y": "git+ssh://z"}}')
    assert [(d.name, d.version, d.exact) for d in dep] == [("lodash", "4.17.15", False)]
    f, _ = builtin_findings(dep)
    assert f and all(x.status == "suspected" and x.confidence == "medium" for x in f)


def test_parsers():
    lock = json.dumps({"packages": {"": {"name": "root"}, "node_modules/a": {"version": "1.0.0"},
                                    "node_modules/a/node_modules/@s/b": {"version": "2.0.0"}}})
    assert {(d.name, d.version) for d in parse_package_lock("package-lock.json", lock)} == {("a", "1.0.0"), ("@s/b", "2.0.0")}
    v1 = json.dumps({"dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}})
    assert {d.name for d in parse_package_lock("package-lock.json", v1)} == {"a", "b"}
    yarn = 'lodash@^4.17.0, lodash@^4.17.15:\n  version "4.17.15"\n  resolved "x"\n\n"@a/b@1.0.0":\n  version "1.0.0"\n'
    assert {(d.name, d.version) for d in parse_yarn_lock("yarn.lock", yarn)} == {("lodash", "4.17.15"), ("@a/b", "1.0.0")}
    reqs = "# c\nrequests[security]==2.19.0 ; python_version>'3'\nflask>=1.0\n-r other.txt\nPyYAML===5.3\n"
    assert {(d.name, d.version) for d in parse_requirements("r.txt", reqs)} == {("requests", "2.19.0"), ("PyYAML", "5.3")}
    toml = '[[package]]\nname = "urllib3"\nversion = "1.26.4"\n'
    assert parse_toml_lock("uv.lock", toml, "PyPI")[0].version == "1.26.4"
    assert parse_toml_lock("Cargo.lock", toml, "crates.io")[0].eco == "crates.io"
    gomod = "module m\nrequire (\n\tgolang.org/x/crypto v0.30.0\n)\nrequire golang.org/x/net v0.10.0\n"
    assert {(d.name, d.version) for d in parse_go_mod("go.mod", gomod)} == {("golang.org/x/crypto", "0.30.0"), ("golang.org/x/net", "0.10.0")}


def test_collect_from_project_and_bad_files_do_not_crash(tmp_path):
    root = write_tree(tmp_path / "p", {
        "package.json": '{"dependencies": {"lodash": "4.17.15"}}',
        "bad/package.json": "{not json",
        "requirements.txt": "requests==2.19.0\n",
        "go.mod": "require golang.org/x/net v0.10.0\n",
        "poetry.lock": "not = [valid",
    })
    ctx = ScanContext(root=root, files=iter_files(root))
    names = {d.name for d in collect(ctx)}
    assert {"lodash", "requests", "golang.org/x/net"} <= names


def test_osv_scanner_npm_audit_pip_audit_parsers():
    osv = {"results": [{"source": {"path": "/x/package-lock.json"}, "packages": [
        {"package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
         "vulnerabilities": [{"id": "GHSA-xxxx", "aliases": ["CVE-2020-8203"], "summary": "Prototype pollution",
                              "database_specific": {"severity": "HIGH"}}]}]}]}
    v = parse_osv_scanner(osv)[0]
    assert v.eco == "npm" and v.severity == "High" and v.ids == {"GHSA-xxxx", "CVE-2020-8203"}
    npm = {"vulnerabilities": {"minimist": {"severity": "critical", "range": "<1.2.6",
                                            "via": [{"title": "Prototype Pollution", "url": "https://github.com/advisories/GHSA-aaaa"}],
                                            "fixAvailable": {"version": "1.2.6"}}}}
    n = parse_npm_audit(npm, "package-lock.json")[0]
    assert n.severity == "Critical" and n.fixed == "1.2.6" and "GHSA-aaaa" in n.ids
    pip = {"dependencies": [{"name": "requests", "version": "2.19.0", "vulns": [
        {"id": "PYSEC-1", "aliases": ["CVE-2018-18074"], "fix_versions": ["2.20.0"], "description": "leak"}]},
        {"name": "ok", "version": "1.0", "vulns": []}]}
    p = parse_pip_audit(pip, "requirements.txt")
    assert len(p) == 1 and p[0].fixed == "2.20.0" and "CVE-2018-18074" in p[0].ids


def test_online_osv_results_are_deduplicated_against_builtin(tmp_path, monkeypatch):
    root = write_tree(tmp_path / "p", {"package.json": '{"dependencies": {"lodash": "4.17.15", "left-pad": "1.0.0"}}'})
    monkeypatch.setattr(deps.shutil, "which", lambda name: None)
    calls: list[str] = []

    def fake(url, payload=None, timeout=10):
        calls.append(url)
        if url == deps.OSV_BATCH:
            return {"results": [{"vulns": [{"id": "GHSA-lodash"}]}, {"vulns": [{"id": "GHSA-leftpad"}]}]}
        if url.endswith("GHSA-lodash"):
            return {"id": "GHSA-lodash", "aliases": ["CVE-2020-8203"], "summary": "dup of builtin"}
        return {"id": "GHSA-leftpad", "aliases": [], "summary": "new issue",
                "database_specific": {"severity": "MODERATE"},
                "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]}

    monkeypatch.setattr(deps, "_http_json", fake)
    ctx = ScanContext(root=root, files=iter_files(root), online=True)
    out = deps.run(ctx)
    titles = [f.title for f in out.findings]
    assert any("left-pad" in t and "GHSA-leftpad" in t for t in titles)
    assert not any("GHSA-lodash" in t for t in titles)  # same advisory as the built-in CVE
    assert any("CVE-2020-8203" in t for t in titles)
    leftpad = next(f for f in out.findings if "left-pad" in f.title)
    assert leftpad.severity == "Medium" and "1.0.1" in leftpad.remediation


def test_no_manifests_is_a_skip(tmp_path):
    root = write_tree(tmp_path / "p", {"a.txt": "x"})
    out = deps.run(ScanContext(root=root, files=iter_files(root), online=False))
    assert out.skipped_reason
