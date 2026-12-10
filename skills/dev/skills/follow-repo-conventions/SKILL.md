---
name: follow-repo-conventions
description: Use before writing code in an existing repository to learn and match its architecture, naming, error handling, and style so the change looks like it belongs.
---

# Follow repo conventions

A correct change that ignores the codebase's patterns is still a bad change. Learn the house style first.

## Read, in this order
1. `CLAUDE.md`, `README.md`, `CONTRIBUTING*`, and any spec or architecture docs they point to. Obey explicit rules (for example "server-only logic stays in lib/", "validate API bodies with Zod", "never trust a client-supplied org id").
2. Package manifests and config: `package.json`, `tsconfig.json`, `pyproject.toml`, lint and format config. Note the language version, strictness, and the scripts for typecheck, lint, test, build.
3. Two or three existing files closest to what you will add (a sibling route, component, service, or test). Copy their structure: imports, error handling, response envelope, logging, naming, folder placement.
4. Shared helpers you should reuse instead of re-implementing: auth guards, API response helpers, DB clients, validation schemas, UI primitives.

## Rules
- Reuse before you write. Search for an existing helper (Grep) before creating a new one.
- Match naming, file layout, and export style exactly. Do not reformat unrelated code.
- Respect layering and boundaries (client vs server modules, data access in one layer, no cross-layer imports the repo forbids).
- Do not add a new library when the repo already has one that does the job.
- Keep generated or hand-written types and migrations consistent: if the repo treats migrations as the source of truth, change the migration and the types together.
- If the repo has a documented known-issue (for example a pre-existing typecheck failure), leave it alone and do not count it against your change.

## Output
Before coding, you can state in two sentences which existing files you are modelling the change on and which helpers you will reuse.
