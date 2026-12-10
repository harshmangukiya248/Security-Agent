---
name: unit-integration-api-tests
description: Use to write and run automated unit, integration, and API tests with the project's own framework (Vitest, Jest, pytest) following the repo's test conventions.
---

# Unit, integration and API tests

## Set up
1. Find the existing framework: `package.json` scripts and devDependencies, `pytest.ini`/`pyproject.toml`, existing `*.test.*`, `*.spec.*`, `test_*.py`. Follow its layout and naming.
2. If there is no framework, add the lightest standard one: Vitest (or Jest if the repo already uses it) for TypeScript, pytest for Python. Add only dev dependencies and a `test` script. Say so in the report.

## Writing tests
- Arrange, act, assert. One behaviour per test. Names state the behaviour and condition.
- Assert on observable outcomes: return values, persisted state, response status and body, emitted events. Avoid asserting on implementation details.
- Mock only the boundaries: network, clock, randomness, third-party SDKs, paid LLM APIs. Never call real external services. Prefer fakes over deep mocks.
- Database or framework dependent code: use the repo's existing test helpers; otherwise isolate the logic into a pure function test and test the handler with injected fakes.
- API tests: exercise the route handler or HTTP endpoint with valid input, each invalid input class, missing or invalid auth, wrong role, wrong tenant, oversized body, and the error envelope shape.
- Table-driven tests for many similar inputs. Use fixtures, not copy-paste.
- No sleeps; use fake timers or await conditions.

## Running
- Run the narrowest scope first (single file), then the whole suite. Capture counts: passed, failed, skipped.
- Run twice to catch order dependence and flakiness.
- If a test fails, decide whether it found a real bug (report it, do not change production code, do not weaken the test) or the test is wrong (fix the test and explain).

## Hygiene
- Fake data only. No secrets in tests. Clean up temp files and state.
- Keep tests fast; slow suites do not get run.
