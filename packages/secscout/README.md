# secscout

A target-agnostic security scanner. Point it at any project directory: it works out what the project
is, runs the checks that apply, and writes a report you can gate a release on. It is the engine behind
the BuildCrew security agent, and it works standalone.

```text
profile -> secrets | deps | sast | iac | config | llm | dynamic (opt-in) -> profile plugins
        -> optional read-only LLM triage -> policy + suppressions -> gate -> md / json / sarif
```

## Install and run

From the BuildCrew repo (the venv lives outside OneDrive):

```powershell
uv venv $env:LOCALAPPDATA\buildcrew\venv --python 3.11
uv pip install --python $env:LOCALAPPDATA\buildcrew\venv\Scripts\python.exe -e ".\packages\secscout[test]"
$env:LOCALAPPDATA\buildcrew\venv\Scripts\secscout.exe scan C:\path\to\project --out reports
```

```text
secscout scan <path> [--url U] [--allow-host H]... [--out DIR] [--policy FILE]
                     [--profile NAME]... [--llm] [--offline] [--format md,json,sarif]
```

Python API:

```python
import secscout
report = secscout.scan("path/to/project", online=False, out_dir="reports")
report.exit_code        # 0 clean, 1 gate failed, 2 incomplete
report.findings         # unsuppressed Finding objects, worst first
```

`scan(path, *, profiles=None, policy_path=None, url=None, allow_hosts=("localhost","127.0.0.1","::1"),
llm=False, out_dir=None, online=True)` returns a `ScanReport` (`secscout.models`). With `out_dir` it writes
`security-report.json`, `.md` and `.sarif`.

**Exit codes:** `0` complete with nothing that fails the gate. `1` the gate failed (default: any Critical or
High). `2` incomplete: a module crashed, a dynamic target was unreachable, a scope violation, bad arguments or
a bad policy file. A crash is never reported as "clean".

## What it checks

| Module | Rule ids | Covers |
|---|---|---|
| secrets | `SEC-SECRET-*` | Provider token shapes, private keys, credentials in URLs, generic assignments, entropy; working tree **and git history** (a secret deleted later is still reported). Values are never stored: only a masked preview and a hash fingerprint. |
| deps | `SEC-DEP-NPM/PYPI/GO/CRATES` | Manifests and lockfiles (npm, yarn, pip, Pipfile.lock, poetry/uv, go.mod, Cargo.lock). Built-in advisory table (offline, small), then OSV (`api.osv.dev`) when online, or `osv-scanner`, `pip-audit`, `npm audit` when installed. |
| sast | `SEC-SAST-*` | Injection (SQL, eval, shell), unsafe deserialization, weak hashes, TLS verification off, wildcard CORS, XSS sinks, weak randomness, JWT misuse, debug mode. `semgrep` is used too when installed. |
| iac | `SEC-IAC-*` | Dockerfile, compose, Kubernetes, Terraform, GitHub Actions workflows (script injection, unpinned actions, token permissions). |
| config | `SEC-CFG-*` | Tracked `.env`, missing `.gitignore` rule, secret-named public env vars, service-role clients in `"use client"` files, debug flags, missing security-header config. |
| llm | `SEC-LLM-*` | Only when LLM use is detected: prompt concatenation, model output reaching `eval`/shell, excessive agency flags, secrets in prompts, missing token limits (OWASP Top 10 for LLM Applications, 2025). |
| dynamic | `SEC-DYN-*` | Opt-in (`--url`). Headers, cookies, CORS, TLS, exposed `/.env` and `/.git/HEAD`. |
| profiles | `SEC-PF-*` | Project-specific static checks. Included: `pillarforge`. |

The profiler (`ProjectProfile`: languages, frameworks, package managers, containers, IaC, CI, OpenAPI,
datastores, auth libraries, LLM usage, public exposure) selects which checks apply; modules that do not apply
are reported as skipped with a reason.

Profiles auto-activate when detected, or are forced with `--profile NAME`. To add one, implement
`detect(profile, ctx)` and `check(ctx)` in `secscout/profiles/` and register it in `PROFILES`.

## Findings

Every `Finding` has `id`, `module`, `rule_id`, `severity` (Critical/High/Medium/Low/Info), `title`,
`description`, `evidence` (always redacted), `remediation`, `target` (`path:line`), `status`
(`confirmed` = observed or fully traced, `suspected` = pattern match, `not_reproducible`), `confidence`,
`cwe`, `owasp`, `reproduction`, `fingerprint`.

**Fingerprints are stable across edits.** They hash `(rule_id, relative path, normalised snippet or secret hash)`
and never a line number, so inserting blank lines does not change them. This lets a pipeline compare a scan
before and after a change and gate only on new findings.

## Policy and suppressions

`.secscout.yml` in the project (or `--policy FILE`):

```yaml
fail_on: [Critical, High]
suppressions:
  - fingerprint: 3f9a1c0b7d2e4a55        # or: rule_id + path (glob)
    reason: accepted until the gateway handles CORS
    owner: platform-security
    expires: 2027-03-31
```

A suppression without a reason, owner or valid unexpired `expires` date is ignored and listed in the report notes.

## Optional tools (all detected on PATH, none required)

`osv-scanner`, `pip-audit`, `npm`, `semgrep` add coverage when present; built-in rules and tables always run.
Nothing is installed for you. In `--offline` mode no network is used at all (semgrep rules and OSV need it).

## LLM triage (`--llm`, optional)

Needs `pip install secscout[llm]` and Claude access. A read-only session reviews up to 25 Critical/High/Medium
findings and can only lower confidence or add up to five new `suspected` findings; it never removes or
re-grades one. The session loads **no settings from the scanned repo** (`setting_sources=[]`), runs in
`dontAsk` mode with only Read/Grep/Glob/Skill, treats all repo text as untrusted data, and loads the
`skills/security` plugin (`bc-security:*`) from `SECSCOUT_SKILLS_DIR` or `<repo>/skills/security`.
If the SDK, auth or network is unavailable the triage module is reported as skipped and the scan continues.
This path is covered by tests with an injected runner; it was not run against the live API.

## Safety

- Static analysis never executes target code. The dynamic module sends only GET and OPTIONS, at most 10
  requests, rate-limited, never follows redirects, and refuses any host not in `--allow-host`
  (default: `localhost`, `127.0.0.1`, `::1`) before sending anything.
- Skips `.git`, `node_modules`, virtualenvs, build output, binaries and files over 1 MB; does not follow
  symlinks outside the project.
- Findings, reports, logs, crash messages and trace attributes are redacted (`secscout.redact.redact_text`).
- Each module runs inside an OpenTelemetry span (`secscout.module.<name>`; attributes `secscout.module`,
  `secscout.findings`, `secscout.skipped`). Uses `opentelemetry-api` only, so spans join a host application's
  trace when a provider is configured and cost nothing otherwise.

## Limits

- Pattern- and table-based checks, not a full data-flow analyser: expect false positives (statuses say so) and
  misses. It complements, and does not replace, a penetration test.
- The offline advisory table is a small snapshot; use online mode or `osv-scanner` for real coverage.
- Dependency versions from loose manifest ranges (`^1.2.3`) are approximated by the lower bound (`suspected`).
- PillarForge's dynamic red-team modules (IDOR, OTP brute force, SSO, PyRIT) remain on branch
  `yash/security-agent` and are **not** ported; the `pillarforge` profile is static-only (RLS, SECURITY DEFINER
  `search_path`, service-role client in client components, public secret env names, API routes without auth
  guards, plaintext trace key).
- Git history scan is capped (500 commits, 20 MB of diff, 100 findings).

## Tests

```powershell
$env:LOCALAPPDATA\buildcrew\venv\Scripts\python.exe -m pytest packages\secscout -q
```

Tests are offline. Sample projects are generated at test time by `secscout.testing_fixtures`
(`build_vuln_sample`, `build_clean_sample`), with fake secrets assembled at runtime so no secret-shaped
literal exists in the repository.
