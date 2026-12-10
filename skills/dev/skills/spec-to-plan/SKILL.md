---
name: spec-to-plan
description: Use at the very start of a Dev task to turn the goal and acceptance criteria (C1..Cn) into a short, ordered implementation plan before touching code.
---

# Spec to plan

Goal: never start coding from a vague spec. Spend a few minutes producing a plan you can check against the criteria.

## Steps
1. Restate the goal in one sentence. List the acceptance criteria by id (C1..Cn) exactly as given.
2. Find ambiguity. For each criterion ask: what input, what output, what happens on error, who is allowed? If an answer is missing and cannot be derived from the repo or specs, write down the most conservative assumption (you will list it in `assumptions`). If the ambiguity makes the task impossible, stop and report `blocked`.
3. Map each criterion to the place in the codebase it touches (files, routes, tables, components). Use Grep/Glob; do not guess paths.
4. Order the work so the build stays green after every step: data/schema first, then logic, then interface, then wiring.
5. Identify risk: auth, multi-tenant data, migrations, secrets, external calls, concurrency, performance. Each risk gets a note on how you will handle it.
6. Write the plan with TodoWrite: 4 to 10 steps, each tied to the criteria it satisfies (for example "Step 2 (C1, C3): add validation to the invite route").

## Output of this skill
A todo list where every criterion appears in at least one step, plus a short list of assumptions and risks. Keep it under 30 lines. Do not write code in this step.

## Anti-patterns
- Planning from file names alone without reading the code.
- A single giant step called "implement feature".
- Adding scope the criteria did not ask for.
