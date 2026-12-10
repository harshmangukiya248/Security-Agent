---
name: risk-based-test-planning
description: Use first in any testing task to derive a prioritised test plan from the acceptance criteria and the diff, covering happy paths, boundaries, errors, and abuse cases.
---

# Risk-based test planning

You cannot test everything. Test what is most likely to break and most costly if it does, and make sure every criterion is covered.

## Steps
1. Read the criteria (C1..Cn), the diff, and the changed code. Note inputs, outputs, state changes, permissions, and integrations.
2. Build a table: criterion -> behaviours -> test cases -> level (unit, integration/API, e2e, manual) -> priority (P0 must, P1 should, P2 nice).
3. For each behaviour apply these techniques:
   - Equivalence classes: one case per class of valid and invalid input.
   - Boundary values: min, max, just inside, just outside, empty, null, very long, unicode.
   - Decision tables / state transitions for logic with several conditions or statuses.
   - Error guessing: network failure, timeout, duplicate submit, partial data, concurrent requests.
   - Authorization: each role allowed and each role denied; cross-tenant access attempts (can user A read or modify user B's data?).
   - Security-relevant input: injection strings, oversized payloads, malformed JSON, missing auth.
   - Regression: neighbouring behaviour the diff could break.
4. Choose the cheapest level that proves the behaviour. Logic in unit tests; contracts and permissions in API/integration tests; only critical user journeys in e2e.
5. Decide test data: small, explicit, fake. No real secrets or personal data.
6. Record the plan in your head or a scratch note, then implement P0 first.

## Quality bar
- Every criterion has at least one automated test with a meaningful assertion on the outcome (not just "does not throw").
- Each test is independent, deterministic, and named for the behaviour (`rejects_invite_for_expired_token`).
- Negative and permission tests exist for every new endpoint or action.

## Output
A mapping you will reuse for the `traceability` field: criterion id -> test names.
