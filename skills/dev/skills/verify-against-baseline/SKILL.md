---
name: verify-against-baseline
description: Use after each meaningful change and before finishing to run the project's typecheck, lint, and build and prove you added no new errors even if the repo already has some.
---

# Verify against the baseline

The pipeline gate compares your result to a baseline taken before you started. Existing errors are tolerated; new ones are not.

## Procedure
1. Find the project's checks: scripts in `package.json` (`typecheck`, `lint`, `build`, `test`), `tsconfig.json`, `pyproject.toml`, `Makefile`. Prefer the repo's own scripts over ad-hoc commands.
2. Run typecheck and lint after each step; run the build before finishing if the change touches routing, config, or shared types.
3. Read failures carefully. Decide: is this error in a file you changed or caused (fix it) or was it present before (leave it, note it)? Use `git stash`-free methods: `git diff --stat` and `git log -1` are fine for context; do not change history.
4. Never silence a check to pass it: no `@ts-ignore`, `eslint-disable`, `any` casts, `# type: ignore`, or loosened config unless the repo already uses that pattern for that case and you justify it in `assumptions`.
5. Run the existing relevant tests for the area you touched. Do not edit protected test files; if a test fails because of your change, fix your code.
6. If a command cannot run (missing dependency, no network), say so in `known_gaps` instead of claiming it passed.

## Reporting
In your report, list the commands you ran and their outcome honestly, including pre-existing failures you left alone.
