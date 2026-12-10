---
name: e2e-browser-tests
description: Use to write Playwright end-to-end tests for critical user journeys when the application can be started locally; skip otherwise and say why.
---

# End-to-end browser tests

E2E tests are slow and brittle; write few, for the journeys that matter most (P0), and only when the app can run locally.

## Preconditions (check first)
- Can the app start locally with fake or test configuration (no real third-party accounts, no production data)? Look at `how_to_run` from the Dev handoff and at the README.
- If it needs infrastructure that is unavailable (database, auth provider), do not fake it with hacks: write the journey as a manual test case instead and note the blocker in the summary.

## Writing
- Use Playwright with the repo's config if present (`playwright.config.*`); otherwise add a minimal config with `webServer` starting the dev server on a fixed port, `baseURL`, retries 0 locally, traces on first retry.
- Select by role, label, and visible text (`getByRole`, `getByLabel`). Avoid CSS and XPath chains. Add `data-testid` only if no accessible selector exists, and mention it.
- Wait on conditions (`expect(locator).toBeVisible()`), never `waitForTimeout`.
- Each test sets up its own data via API or fixtures and is independent of order.
- Cover: the main success journey per criterion, one validation error path, one permission-denied path. Check URL, visible content, and a persisted result.
- Accessibility smoke: key page has a heading, form fields have labels, keyboard focus reaches the primary action.

## Running
- Install browsers once (`npx playwright install chromium`). Run headless. Capture the pass and fail counts. On failure inspect the trace or screenshot before deciding whether it is a product bug or a test problem.
- Never put credentials in tests. Use seeded fake users from the repo's fixtures.
