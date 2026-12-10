---
name: exploratory-testing
description: Use after scripted tests pass to run a time-boxed exploratory session that tries to break the feature in ways the criteria did not anticipate.
---

# Exploratory testing

Scripted tests confirm what you expected. Exploration finds what you did not.

## Session charter (write it first, one line)
"Explore <feature/area> with <resources/technique> to discover <risk>." Time-box it: about 15 to 30 tool calls.

## Heuristics (pick several)
- Data: empty, whitespace, very long, unicode and emoji, negative, zero, huge numbers, duplicates, case variations, dates at boundaries and time zones.
- Sequence: do steps out of order, repeat, cancel midway, resubmit, double-click, use stale state.
- Interruption: failures from dependencies, timeouts, partial writes, concurrent actions.
- Permissions: another role, another tenant, logged-out, expired token, tampered ids in URLs and bodies.
- Environment: missing env variables, absent optional config, first run on empty database.
- Consistency: do list views, detail views, counts, and exports agree? Do errors say something helpful and avoid leaking internals?
- Consumers: what else calls the changed code? Exercise the neighbours.

## Method
1. Run the feature through the API, the CLI, or a headless browser (when the app runs locally). Observe actual behaviour, logs, and responses.
2. Note anything surprising. Reproduce it before reporting. Minimise the steps.
3. Turn every confirmed, automatable discovery into a regression test. Turn judgement-based observations into manual test cases.
4. Record in the summary: charter, what you tried, what you found, what you did not cover.

## Rules
- Do not modify production code. Do not hit real external services. Fake data only.
