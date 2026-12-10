# BuildCrew — Multi-Agent Build → Test → Secure Workflow

> Working name: **buildcrew** (rename freely; it only appears in the folder, package and CLI names).
> Location: `corepillar/buildcrew/` — a sibling of `pillarforge/`, never inside it.
> Status: BUILT (phases P0-P7 implemented 2026-12-03). See [README](../README.md), [ARCHITECTURE](ARCHITECTURE.md) and [ADR 0001](adr/0001-agent-sdk-spike.md).
> Deviations from this plan: security gate is baseline-aware ("new_only") and crew commits are squashed before each scan; a `test_gaps` retry loop (coverage gaps go back to Test, not Dev) was added; `buildcrew trace replay` was dropped (`spans.jsonl` is the local audit record); `doctor --live` replaces the Phase 0 manual spike check; PillarForge's dynamic attack modules were not ported (static `pillarforge` profile only).
> Not yet verified: a real Dev/Test model run (build environment's Claude login had expired) and a real AgentHub ingest (needs your tracing key). Run `buildcrew doctor --live` and `buildcrew trace-check`.

## 1. Goal

One command takes a task spec and drives three agents in order, then hands you a reviewed branch and a full trace:

```
task spec ──► DEV agent ──► TEST agent ──► SECURITY agent ──► human approval
                 ▲              │               │
                 └── fix loop ──┴── fix loop ───┘   (bounded retries)

Every step of every agent ──► ONE trace in AgentHub (tracing key) ──► you read it there
```

Hard requirements from the brief:
1. Dev agent builds the product (default target: PillarForge; works on any repo).
2. Test agent triggers automatically after Dev, writes the test cases itself, runs them itself.
3. Security agent triggers after Test, scans the **whole product** for what its profile needs (secrets in code, deps, SAST, config, auth, API, LLM risks, dynamic checks).
4. Security agent is **generic**: usable on any project, not just PillarForge.
5. The whole run carries one AgentHub tracing key; start-to-end visibility in AgentHub's Traces UI.
6. Lives outside `pillarforge/`, built to best practice.

## 2. What already exists (findings from the repo)

| Finding | Consequence for the plan |
|---|---|
| A security agent exists on branch `origin/yash/security-agent` (`security-agent/`: TS scan orchestrator with 18 modules, Python chat-guard, PyRIT red team, Finding schema with OWASP/ATLAS mapping, local-only guard, cheap-model caps, honest `confirmed/suspected` statuses). | **Reuse the ideas and the generic modules, not the package.** Its modules are PillarForge-specific (Supabase IDOR, OTP, Okta SSO, trace ingest). We extract the generic parts into a new target-agnostic agent and keep the PillarForge-specific ones as a *profile plugin*. |
| In the working tree, `pillarforge/security-agent/` holds only `.env` + `__pycache__` (sources live on the branch). The `.env` has real keys and is untracked. | Do not copy or commit it. Port from the branch via `git show`. Keep keys out of BuildCrew entirely (env only). |
| AgentHub trace ingest: OTLP at `/api/v1/traces`, Bearer `tk_live_…`/`tk_test_…`, accepts `gen_ai.*`, `traceloop.*`, `openinference.*` attributes; maps spans to kinds (llm/tool/function…), reads token usage, model, input/output; idempotent; stitches a session across batches (`lib/tracing/otlp/*`). | We emit standard OpenTelemetry spans. No custom ingest work. Existing `agents-scripts/*.py` prove the Traceloop path works end to end. |
| `Specs/SECURITY-REVIEW.md` already has a PillarForge threat model (STRIDE-lite). | Becomes the content of the `pillarforge` security profile. |
| `npm run typecheck` fails on known pre-existing errors; no test framework in PillarForge. | Gates compare against a **baseline** ("no new errors"), and the Test agent is allowed to introduce Vitest/Playwright config. |

## 3. Architecture

### 3.1 Core principle: deterministic orchestrator, agentic workers
The pipeline is a plain Python state machine, **not** an LLM deciding the order. Each stage is a bounded Claude Agent SDK session. This gives predictable triggers, resumable runs, hard budgets, and a clean trace tree. (Anthropic's guidance: prompt-chain + evaluator/optimizer loop; use the simplest structure that works.)

### 3.2 Components

```
buildcrew/
├─ pyproject.toml, crew.yaml, .env.example, README.md
├─ docs/  PLAN.md, ARCHITECTURE.md, adr/0001-…
├─ src/buildcrew/
│  ├─ cli.py                 # buildcrew run | resume | status | scan
│  ├─ orchestrator/          # pipeline.py, state.py (state.json), gates.py, budget.py
│  ├─ agents/
│  │   ├─ base.py            # AgentRunner: SDK session, tool allowlist, hooks, budget, schema-validated output
│  │   ├─ dev/   prompt.md, policy.py
│  │   └─ test/  prompt.md, policy.py
│  ├─ contracts/             # pydantic: TaskSpec, DevReport, TestReport, SecurityReport, Finding
│  ├─ tracing/               # otel.py, hooks.py (SDK events → spans), redact.py, jsonl_fallback.py
│  └─ sandbox/               # worktree.py (isolated git worktree), policy.py (path/command rules)
├─ packages/secscout/        # SECURITY AGENT: standalone, own CLI `secscout scan <path|url>` (see §5)
├─ tests/                    # unit + pipeline tests with a FakeAgentRunner
└─ fixtures/vuln-sample/     # deliberately vulnerable repo (planted secrets, SQLi, vulnerable deps…)
```

### 3.3 Handoffs: typed artifacts, not chat
Each stage writes a validated JSON artifact into `runs/<run_id>/` (kept **outside OneDrive**, e.g. `%LOCALAPPDATA%\buildcrew\runs`, plus worktrees there too — OneDrive syncing `node_modules`/`.venv`/worktrees is slow and corrupts git state).

| Stage | Input | Output artifact |
|---|---|---|
| Dev | `TaskSpec` (goal, acceptance criteria, constraints), target repo | commits on branch `crew/<run_id>` in an isolated worktree + `dev-report.json` (diff summary, files, how to run, assumptions, known gaps) |
| Test | spec + **diff + dev-report only** (not Dev's reasoning) | tests committed to the same branch + `test-report.json` (requirement→test traceability matrix, pass/fail, coverage, flaky reruns) |
| Security | the branch/working tree + project profile | `security-report.json` + `.md` + `.sarif`, severity counts, gate verdict |

Independence matters: the Test agent never sees Dev's chain of thought, so it can't inherit its blind spots. Security sees only code and artifacts.

### 3.4 Triggers and gates

| Transition | Trigger condition (hard gate) | On failure |
|---|---|---|
| Dev → Test | Dev reports done **and** build/lint/typecheck show no new errors vs. baseline | back to Dev with the errors (max 2) |
| Test → Security | All new tests pass, rerun-stable, acceptance criteria each covered by ≥1 test | failures go back to Dev as a bug list (max 3 loops), then stop |
| Security → Done | No Critical/High findings after policy suppressions | Critical/High go to Dev as a fix list (max 2), then **re-run Test and Security** (regression), then stop |
| Done → merge | **Human approval** | BuildCrew never pushes, merges or deploys |

When retries are exhausted the run ends `BLOCKED` with a clear report; it never loops forever.

### 3.5 Agent safety and budgets (least privilege)
- Per-agent tool allowlist and permission mode, enforced by SDK hooks, not just prompt text.
  - Dev: read/write inside the worktree, shell limited to build/test/git (no network except package registries, no `git push`).
  - Test: write only to test dirs + test config; **cannot edit production code** (a failing test is a finding, not something to "fix" by changing the app).
  - Security: **read-only** on source; reports go to the run dir; network only to the allowlisted dynamic target.
- Budget caps per stage and per run: max turns, max USD, wall-clock timeout; the orchestrator aborts cleanly and the trace records why.
- Prompt-injection posture: repository contents, test output and scanned files are untrusted *data*. Prompts say so; hooks block secret-file reads and out-of-scope commands regardless of what the text says.
- Secrets: loaded from env only, never in prompts, artifacts or traces (see §4.3).

## 4. Tracing to AgentHub

### 4.1 Trace shape — one trace per run
```
crew.run                              (root; run_id, task, repo, base sha, final verdict, total cost)
├─ stage.dev        [iteration 1]     (agent span)
│   ├─ llm  (model, tokens in/out/cache, cost, finish reason)
│   ├─ tool Read / Edit / Bash …      (input, output, duration, status)
│   └─ artifact.dev_report
├─ gate.dev_to_test                   (pass/fail + reasons)
├─ stage.test       [iteration 1]
├─ gate.test_to_security
├─ stage.security   [iteration 1]
│   ├─ tool secscout.secrets / sast / deps / iac / dynamic …
│   └─ llm triage
├─ gate.security_verdict
└─ (fix loops appear as stage.dev [iteration 2], stage.test [iteration 2] …)
```
Attributes follow what AgentHub already maps: `gen_ai.request.model`, `gen_ai.usage.*`, `gen_ai.tool.name`, `traceloop.span.kind` (workflow/agent/tool/task), plus `crew.run_id`, `crew.stage`, `crew.iteration`. `service.name=buildcrew`.

### 4.2 How the data is captured
The Claude Agent SDK drives the Claude Code CLI as a subprocess, so Anthropic-SDK auto-instrumentation (Traceloop's) will **not** see the model calls. Therefore:
- OpenTelemetry SDK + OTLP/HTTP exporter pointed at `<AgentHub>/api` (the SDK appends `/v1/traces`), header `Authorization: Bearer $BUILDCREW_TRACING_KEY`.
- Spans are built from SDK hook events (`PreToolUse`/`PostToolUse`, `SubagentStart`/`Stop`) and message stream (`AssistantMessage` usage, `ResultMessage` cost/turns), plus explicit spans for stages and gates.
- Phase 0 spike must confirm which SDK events carry enough data (token usage per call, tool I/O); if some are only available per-session, we record per-session LLM spans and keep per-tool spans exact.
- Context propagation: one W3C trace id for the run. If a stage runs as a separate process (e.g. `secscout` standalone), pass `TRACEPARENT` so it joins the same trace.

### 4.3 Trace safety and reliability
- **Redaction before export** (span processor): known key shapes (`sk-`, `tk_live_`, AWS, GitHub, JWT, private keys), `.env` contents, high-entropy strings. Essential because the Security agent *finds* secrets and must never leak them into traces/reports (store `fingerprint + file:line + masked preview` only).
- Content size caps per attribute; large outputs become artifact references.
- **Never block work on tracing**: `BatchSpanProcessor`, `force_flush` on exit/abort, and a local `events.jsonl` that is the audit source of truth; failed export can be replayed (`buildcrew trace replay <run_id>`).
- Dedicated AgentHub project ("BuildCrew") and its own `tk_` key; `tk_test_` key for development.

## 5. Security agent ("secscout") — generic by design

Standalone package + CLI (`secscout scan <path>` / `--url <target>`), also called by the crew. No PillarForge assumptions in the core.

### 5.1 Pipeline
1. **Profile** (recon): detect languages, frameworks, package managers, containers, IaC, CI configs, OpenAPI specs, datastores, auth libraries, **LLM/agent usage**, public exposure. Output a *project profile*; the profile selects which checks apply ("as per the project's requirements").
2. **Static layer — orchestrate proven tools, don't reinvent them**, normalise to one `Finding` schema + SARIF:
   | Area | Tool (pluggable adapter) | Built-in fallback if tool missing |
   |---|---|---|
   | Secrets (working tree **and git history**) | gitleaks / trufflehog | regex + entropy scanner (port `secretLeakScan`) |
   | SAST | semgrep (language rulesets, OWASP) | LLM-assisted review of risky sinks |
   | Dependencies / CVEs | osv-scanner, npm audit, pip-audit | lockfile advisory check (port `dependencyAudit`) |
   | IaC / containers | trivy, checkov | basic Dockerfile/compose/k8s rules |
   | SBOM / licences | syft (CycloneDX) | — |
   | Config / headers | built-in | port `securityHeaders` |
3. **Reasoning layer (LLM, read-only)**: dedupe, false-positive triage, exploitability reasoning with reachability, STRIDE threat model from the profile, review of authN/authZ, input handling, crypto use, SSRF/redirects, file handling. If LLM usage is detected: **OWASP LLM Top 10** checks (prompt injection, insecure output handling, excessive agency, secret leakage).
4. **Dynamic layer (opt-in)**: only with an explicit `--url`, a target **allowlist** (default localhost only, as the existing agent enforces), rate limits and a sandboxed run of the target. ZAP-baseline/nuclei adapters + generic authz/IDOR probe helpers. Never against production.
5. **Profiles/plugins**: `profiles/<name>/` adds project-specific checks. First plugin: `pillarforge` (port IDOR/RLS, tracing-key, OTLP ingest abuse, SSO, invite/role abuse, judge-prompt-injection from the existing 18 modules + `SECURITY-REVIEW.md`).
6. **Report**: `Finding` = id, severity, CWE, OWASP/ATLAS mapping (never guessed IDs), evidence (redacted), reproduction, remediation, status `confirmed | suspected | not_reproducible`, confidence. Outputs: Markdown, JSON, SARIF. `policy.yaml` defines gate thresholds and suppressions (with owner + expiry). Exit codes: 0 clean, 1 gate failed, 2 incomplete (module crashed) — same convention as today's tool.

### 5.2 Safety for scanning *arbitrary* projects
- Static analysis never executes the target's code. Dynamic mode runs the target in a container/sandbox with no host mounts and an egress allowlist.
- All scanned content is untrusted input (prompt-injection from a README or code comment must not steer the agent): read-only tools, no shell for the LLM layer, no outbound network.
- Secrets found are masked everywhere; raw values never leave memory.

## 6. Engineering practices
- Python 3.11, `uv`/pip + `pyproject.toml`, `ruff`, `mypy --strict` on contracts, `pytest`.
- Pydantic contracts for every handoff; agents must end with schema-valid output (retry once on invalid).
- `crew.yaml` for models, budgets, gates, retry limits, tool policies; env for secrets. Model per stage is config (default: strongest model for Dev, mid-tier for Test and triage; bulk work is done by tools, not tokens).
- Resumable: `state.json` after every transition; `buildcrew resume <run_id>`.
- Testing the crew itself: pipeline tests with a `FakeAgentRunner` (no API cost), gate/budget/retry unit tests, trace-shape tests against a local OTLP sink, and `fixtures/vuln-sample` with planted issues that secscout **must** find (and a clean fixture it must not flag).
- ADRs for key decisions; README with 10-minute quickstart; CI (lint, types, tests); Windows-first (PowerShell scripts), tools installed via pip/winget or run through Docker when no Windows binary.
- Commit/PR discipline: crew commits only to `crew/<run_id>` branches; no pushes, force-ops or config changes.

## 7. Phases and exit criteria

| Phase | Work | Done when |
|---|---|---|
| **P0 Spike** | Verify Claude Agent SDK surface (subagents, hooks, usage data); send one hand-made OTLP trace to AgentHub with a `tk_test_` key and see it in Traces | Findings written in an ADR; decisions in §8 confirmed |
| **P1 Foundations** | Project skeleton, contracts, config, state machine, worktree sandbox, budgets, tracing module (+JSONL fallback, redaction) | `buildcrew run` with fake agents produces the full trace tree in AgentHub |
| **P2 Dev agent** | Prompt, tool policy, baseline-aware build gate, DevReport | Builds a small PillarForge task on `crew/<id>` with a clean gate |
| **P3 Test agent** | Independent test planner/writer/runner, traceability matrix, flake rerun, tests-only write policy | Writes and runs real tests for P2's change; failing test loops back to Dev |
| **P4 secscout core** | Profiler, tool adapters, built-in fallbacks, Finding/SARIF, policy, redaction | Finds every planted issue in `vuln-sample`, zero false positives on the clean fixture |
| **P5 secscout depth** | LLM triage + threat model, OWASP LLM checks, dynamic layer with allowlist, `pillarforge` profile | Runs on PillarForge and one unrelated project (e.g. a Python service) with sensible, different check sets |
| **P6 Integrate** | Gates, fix loops, regression re-run, human approval step, `resume` | End-to-end run on a real task; retries exhaust to `BLOCKED` cleanly |
| **P7 Harden** | Prompt-injection and budget-abuse tests, trace review in AgentHub, docs, CI | Demo run read end-to-end purely from AgentHub's trace view |

Order is deliberate: tracing and the pipeline skeleton come first so every later agent is observable from day one. P2/P3 and P4 are independent and can proceed in parallel after P1.

## 8. Decisions needed (defaults I will use if you don't object)
1. **Name/location:** `buildcrew` at `corepillar/buildcrew/`.
2. **Runtime:** Python + Claude Agent SDK (matches your Traceloop sample agents; secscout's TS pieces get ported or wrapped).
3. **AgentHub endpoint:** which instance (production `pillarforge.corepillar.ai` vs local), and a dedicated project + `tk_` key for BuildCrew. Key goes in `.env`, which I never read or print.
4. **Autonomy:** fully automatic Dev→Test→Security with fix loops, **one** human approval at the end (no auto-push/merge).
5. **Target scope:** Dev agent works on any repo path; PillarForge is the default and first target.
6. **Security tools:** OK to install gitleaks, semgrep, osv-scanner, trivy (open source) — dynamic scanning stays opt-in and localhost-only by default.

## 9. Risks
| Risk | Mitigation |
|---|---|
| SDK doesn't expose per-call token usage | P0 spike; fall back to per-session LLM spans, exact tool spans |
| Secrets or customer code leak into traces | Redaction processor + size caps + masked findings; tested with planted secrets |
| Runaway cost/loops | Hard per-stage and per-run caps; bounded retries; `BLOCKED` terminal state |
| Dev "fixes" tests instead of code, or Test "fixes" app | Separate agents, write-policy hooks, Test cannot touch production code |
| False positives drown real findings | Tool corroboration + LLM triage + `confirmed/suspected` status + suppressions with expiry |
| Scanning hostile repos | Static-only default, sandboxed dynamic, read-only LLM layer |
| OneDrive sync damaging worktrees/venvs | Runs and worktrees under `%LOCALAPPDATA%`; keep `.venv` out of OneDrive |
| PillarForge baseline already red (typecheck) | Gates compare to a recorded baseline |
