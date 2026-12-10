---
name: contract-and-property-tests
description: Use to verify API/schema contracts and to find edge cases with property-based testing for parsers, validators, calculations, and data transformations.
---

# Contract and property tests

## Contract tests
- Identify the interface: HTTP response envelope, request schema, event payloads, function signatures used across modules.
- Assert shape, types, required and optional fields, status codes, and error codes (branch on error `code`, not message text). Validate with the project's schema (Zod, JSON Schema, pydantic) where one exists.
- Check backward compatibility: existing fields keep name, type, and meaning; new fields are optional.
- For consumers of external services use recorded fixtures or fakes and assert how your code handles malformed, partial, and error responses.

## Property-based tests
Use when a function has a clear invariant across many inputs (`fast-check` for TypeScript, `hypothesis` for Python; add as a dev dependency only if justified).
Good properties:
- Round trip: `decode(encode(x)) == x`.
- Idempotence: `f(f(x)) == f(x)` (normalisation, sorting, dedupe).
- Invariants: totals never negative, ids unique, output length bounds, monotonicity.
- Oracle: compare to a simple slow reference implementation.
- Never throws unhandled exceptions for arbitrary input (fuzz validators and parsers with weird unicode, huge strings, nested structures).

## Practice
- Keep generators bounded and runs deterministic (fixed seed in CI, print the seed on failure).
- When a property fails, minimise the counterexample, then add it as a plain regression test and report the bug.
- Do not use property tests where the expected output is not independent of the implementation.
