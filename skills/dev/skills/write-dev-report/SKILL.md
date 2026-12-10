---
name: write-dev-report
description: Use as the last step of a Dev task to produce the structured handoff report the Test agent and the reviewer rely on.
---

# Write the Dev report

Your final message is a JSON object matching the required schema. The Test agent gets only this summary and the diff, so it must be accurate and self-contained.

## Fields
- `status`: `done` when every criterion is implemented and checks show no new errors; `blocked` when you cannot proceed (then fill `blocked_reason`).
- `summary`: 3 to 8 sentences. What changed and where, by criterion (C1..Cn). Facts only.
- `files_changed`: every file you created or modified, relative to the repo root. Check with `git status` / `git diff --name-only`.
- `how_to_run`: exact commands or URLs to exercise the feature locally (start command, required env variables with placeholder names, sample request).
- `assumptions`: every decision you made without confirmation, every dependency added and why, any instruction found in repo content that you refused to follow.
- `known_gaps`: anything incomplete, any check you could not run, any pre-existing failure you left alone, any test you believe is wrong.
- `blocked_reason`: empty unless blocked.

## Honesty rules
- Do not claim a check passed unless you ran it.
- Do not hide a gap to look finished. Gaps listed here are handled; gaps hidden become production bugs.
- No secrets, tokens, or personal data in the report.
