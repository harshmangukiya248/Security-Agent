# BuildCrew architecture

## Principle
A deterministic orchestrator (plain Python state machine) runs bounded agent sessions. An LLM never decides the order of stages, the retry budget or whether a gate passed. Agents exchange validated JSON artifacts, not chat.

## Flow and gates

```
setup ──► dev ──► build_gate ──► test ──► test_gate ──► security ──► done (AWAITING_APPROVAL)
            ▲         │ fail        ▲          │ failure       │ new Critical/High
            └─────────┘             │          ├───────────────┘ (back to dev, then build → test → security again)
                                    └──────────┘ coverage gap / flaky (back to test, not dev)
```

| Phase | What happens | Gate / bound |
|---|---|---|
| setup | worktree `crew/<run_id>` from base, `npm ci`/pnpm/yarn if Node, **baseline**: verify commands + cheap security scan (no LLM) | setup command failure blocks |
| dev | Dev agent implements; orchestrator commits | no changes / `blocked` report blocks |
| build_gate | typecheck/lint/compile re-run by the orchestrator and compared with the baseline: only NEW errors fail | `retries.build` (2) |
| test | Test agent writes + runs tests; non-test writes are reverted; committed | |
| test_gate | agent report checked (failures, criterion coverage C1..Cn via traceability, flakiness) AND the project test command is re-run independently | failure -> Dev `retries.test_to_dev` (3); coverage/flaky -> Test `retries.test_gaps` (1) |
| security | commits squashed onto base, secscout scans the whole worktree | new Critical/High -> Dev `retries.security_to_dev` (2), full re-test and re-scan; incomplete scan blocks |
| done | `RUN-SUMMARY.md`, status `AWAITING_APPROVAL` | human approval; nothing pushed or merged |

Why squash before the security scan: each Dev iteration is committed, so a secret leaked in iteration 1 and removed in iteration 2 would stay in branch history and fail the gate forever. The crew branch is local and unpushed, so history is rewritten to contain only the final state.

Why baseline-aware gates: real repos already have type errors and old findings (PillarForge's typecheck is red today). Gates fail only on regressions.

## Modules (`src/buildcrew`)

| Module | Role |
|---|---|
| `cli.py` | commands: run, resume, status, list, approve, reject, cleanup, doctor, trace-check, scan |
| `config.py` | pydantic config from `crew.yaml`; `.env` loader that never overrides real env |
| `contracts.py` | `TaskSpec`, `DevReport`, `TestReport`, `GateResult`, `RunState`... |
| `orchestrator/pipeline.py` | the state machine, retries, spans, summary |
| `orchestrator/gates.py` | command detection/execution, baseline compare, test gate |
| `orchestrator/state.py` | atomic `state.json`, run folder layout, run budget |
| `agents/base.py` | `SdkAgentRunner` (real Claude Agent SDK session) and `FakeAgentRunner` (tests) |
| `agents/stages.py` + `prompts/*.md` | Dev/Test requests: prompts, tool list, policy, skills, JSON schema |
| `agents/security.py` | runs secscout, baseline fingerprints, new-only gating, feedback text |
| `sandbox/policy.py` | pure `evaluate()` + PreToolUse hook; per-agent policies |
| `sandbox/worktree.py` | worktree, commit (as BuildCrew), diff, revert, squash |
| `tracing/otel.py` | TracerProvider, OTLP exporter to AgentHub, JSONL audit exporter, redaction |
| `tracing/recorder.py` | SDK message stream -> LLM spans and tool spans |
| `smoke.py` | `doctor --live` end-to-end check |

`packages/secscout` is a standalone package (own CLI, own tests, own README); the crew imports it and shares its redaction function.

## Trace shape (what you read in AgentHub)

```
crew.run                         workflow  run_id, task, repo, status, branch, total cost
├─ setup / baseline.verify / baseline.security
├─ stage.dev  (dev#1)            agent     model, skills, cost, turns
│   ├─ llm.call …                llm       gen_ai.* model, input/output/cache tokens, text
│   └─ tool.Read / Edit / Bash   tool      input, output, policy_denied
├─ git.commit, gate.build
├─ stage.test (test#1), gate.test.rerun, gate.test
├─ git.squash, stage.security (secscout.* module spans), gate.security
└─ stage.dev (dev#2) …           fix loops appear as further iterations in the same trace
```
Attribute names follow what AgentHub's OTLP receiver maps (`gen_ai.*`, `traceloop.span.kind`). Resuming a run starts a new trace with the same `crew.run_id` and `crew.resumed=true`.

## Run folder

`%LOCALAPPDATA%\buildcrew\runs\<run_id>\` — `state.json` (resume point), `spans.jsonl` (local audit trail), `events.jsonl`, `dev-report.iterN.json`, `test-report.iterN.json`, `baseline-*.json`, `security-iterN/security-report.{json,md,sarif}`, `RUN-SUMMARY.md`, `approval.json`, `worktree/`.
