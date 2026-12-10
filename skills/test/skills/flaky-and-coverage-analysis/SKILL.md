---
name: flaky-and-coverage-analysis
description: Use after writing tests to detect flakiness, check coverage of the changed code, and confirm the tests would actually fail if the behaviour broke.
---

# Flakiness, coverage, and test strength

Green tests are only valuable if they are stable and sensitive.

## Flakiness
1. Run the new tests at least twice (three times for async, timing, or network-adjacent code). Any difference between runs is a flake: record the test name in `flaky`.
2. Typical causes: shared state or ordering, real time and sleeps, randomness without a seed, unawaited promises, port collisions, leftover files, time zones. Fix the test (fake timers, isolation, deterministic data) and rerun until stable.
3. Never "fix" flakiness by adding retries or skipping.

## Coverage of the change
1. If the framework supports coverage (`--coverage` for Vitest/Jest, `pytest --cov`), run it and look only at files in the diff.
2. For each uncovered branch or error path in changed code, decide: write a test, or justify why not (unreachable, trivial). Chasing a percentage is not the goal; covering decisions and failure paths is.

## Test strength (does it catch bugs?)
For each important test, sanity-check sensitivity: temporarily invert a condition or change a constant in a scratch copy or via a tiny local edit that you immediately revert, rerun, and confirm the test fails. Only test files may be changed by you, so do this on a copy of the logic in a temp file or by reasoning, not by editing production code. If a test would still pass with the behaviour broken, strengthen the assertion.

## Report
Fill `flaky` (names, empty if none) and mention coverage findings and any strength fixes in `summary`.
