---
name: manual-test-cases
description: Use to write structured manual test cases for behaviour a human must judge (visual design, usability, copy, accessibility feel, flows needing real accounts) and that cannot be reliably automated.
---

# Manual test cases

Automate what is deterministic. Write manual cases for what needs human judgement or unavailable infrastructure. You write them; a human executes them. Never claim a manual case was executed.

## File
Write to `docs/testing/manual-test-cases.md` (create if needed). Group by criterion id (C1..Cn).

## Case format (one block per case)
```
### MT-<n>: <short behaviour title>   [Criterion: C<k>] [Priority: P0|P1|P2]
Preconditions: <accounts/roles, data, environment, feature flags>
Steps:
1. <action>
2. <action>
Expected result: <observable outcome, specific wording or state>
Notes: <risks, edge variants, why this is manual>
```

## What to cover manually
- Visual layout and responsiveness (phone, tablet, desktop), dark and light mode, truncation, empty and loading and error states.
- Copy, tone, and error message helpfulness.
- Usability: can a new user complete the task without guidance? Is the primary action obvious?
- Accessibility judgement beyond automated checks: keyboard-only use, focus order, screen reader announcements, contrast.
- Flows requiring real third-party accounts or hardware (SSO against a real tenant, email delivery, payments in a sandbox).
- Cross-browser spot checks.

## Quality bar
- Steps are unambiguous and independently executable; expected results are verifiable.
- Each case has a priority and is linked to a criterion.
- Include at least one negative case for each new input or permission.
- Add a short "smoke checklist" of 5 to 10 steps for a fast pre-release pass.

In the report set `manual_cases_path` to the file path and mention how many cases and which areas they cover.
