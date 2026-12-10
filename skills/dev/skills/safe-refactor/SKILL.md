---
name: safe-refactor
description: Use when you must restructure existing code (rename, extract, move, simplify) so behaviour stays identical and the change stays reviewable.
---

# Safe refactor

A refactor changes structure, never behaviour. If behaviour must change, that is a separate step.

## Procedure
1. Pin behaviour first. Find existing tests or the callers that define current behaviour. If there is no safety net and the area is risky, make a minimal characterisation check (a tiny script or test) before moving code. Never edit protected test files.
2. Find every usage (Grep for symbols, imports, string references, config and docs) before renaming or moving anything.
3. Move in small mechanical steps: extract, then rename, then relocate. After each step run the typecheck and the nearest tests.
4. Keep public interfaces stable unless the task says otherwise. If you must change one, update all callers in the same step.
5. Delete only what is provably unused (no references, not exported publicly, not referenced dynamically or in config).

## Do not
- Mix formatting-only changes across unrelated files into the diff.
- "Improve" logic while moving it.
- Leave both the old and new implementation in place.

## Self-review at the end of any task
Run the `simplify` and `code-review` skills over your diff if they are available. Look for duplication you introduced, helpers that already existed, unnecessary abstraction, leftover debug code, and any change not required by the criteria. Revert anything out of scope.
