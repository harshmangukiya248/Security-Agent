---
name: bug-report-writing
description: Use whenever a test fails because of a product defect, to report it so a developer can reproduce and fix it without further questions.
---

# Bug report writing

A failing test is a finding. Report it precisely in the `failures` list (`test`, `reason`, `suspected_cause`) and describe the details in the summary when needed.

## Before you report
1. Reproduce it twice. Rule out a test bug (wrong expectation, bad data, order dependence). If the test is wrong, fix the test and say so.
2. Minimise: the smallest input and steps that still fail.
3. Check whether the behaviour is a requirement or an assumption; cite the criterion id.

## Content of each failure
- `test`: the exact test name and file.
- `reason`: expected vs actual in one or two lines, including the specific values, status code, or error message.
- `suspected_cause`: file and function you believe is responsible, and why (point to the line of logic). Mark it as a hypothesis if unsure. Do not edit production code to prove it.
- Impact: who is affected and how bad (data loss, security, wrong result, cosmetic).
- Repro: exact command or request to reproduce.

## Rules
- Facts first, no blame, no speculation presented as fact.
- Never include secrets or personal data in a report.
- Never weaken, skip, or delete the failing test to make the run green. The pipeline sends your failure list back to the Dev agent, and the test stays.
