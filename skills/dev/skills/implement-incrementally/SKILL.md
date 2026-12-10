---
name: implement-incrementally
description: Use while implementing a feature to deliver it in small, verifiable steps that each leave the project buildable, instead of one large unchecked change.
---

# Implement incrementally

## Loop (repeat per plan step)
1. Pick the next todo. Read the exact code you are about to change.
2. Make the smallest change that satisfies that step.
3. Verify: run the fastest relevant check (typecheck for a type change, the unit test or script for logic, a quick manual run for wiring). Fix immediately; do not stack unverified changes.
4. Mark the todo done. Move on.

## Practices
- One concern per step. Do not mix a refactor with a behaviour change.
- Prefer additive changes: new function, new route, new column with a default, over rewrites of working code.
- Keep functions small and named for what they do. Prefer early returns over deep nesting. Make illegal states unrepresentable with types where the language allows.
- Handle failure where it happens: validate at the boundary, return typed errors, never swallow exceptions silently.
- Leave no debug output, commented-out code, TODOs without owner, or unused imports.
- Database or schema changes: add a new migration; never edit an applied one. Make it backwards compatible with the running code where practical.
- Dependencies: add only if needed, pin through the lockfile, and note the justification in `assumptions`.
- Comments explain why, not what. Update docs and `.env.example` when behaviour or configuration changes.

## Stop conditions
- A step needs information you cannot get from the repo: report `blocked`, do not guess.
- Three failed attempts at the same error: step back, re-read the code, and look for the real cause; do not loosen types or disable checks to silence it.
