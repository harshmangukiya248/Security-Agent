---
name: defensive-coding
description: Use whenever code touches user input, authentication, authorization, data access, secrets, files, the network, or LLM calls, to build security and robustness in from the start.
---

# Defensive coding

Security and correctness are cheaper to build in than to bolt on. Apply this checklist to every change that crosses a trust boundary.

## Input and output
- Validate all external input at the boundary with a schema (Zod, pydantic, etc.): type, length, range, allowed values. Reject by default.
- Encode output for its context (HTML, SQL, shell, URL). Use parameterised queries and ORM query builders; never build SQL, shell commands, or file paths by concatenating input.
- Limit sizes: request bodies, uploads, list lengths, pagination. Add timeouts to every outbound call.

## Identity and access
- Derive identity and tenant from the authenticated session on the server. Never trust a client-supplied user id, org id, or role.
- Check authorization on every route and action, not only in the UI. Check object-level access (does this user own or belong to this record?).
- Use the repo's existing guard helpers. Fail closed on missing or ambiguous permissions.

## Secrets and data
- Never hard-code keys, tokens, passwords, or connection strings. Read from environment variables and document placeholders in `.env.example`.
- Never log secrets, tokens, or personal data. Return masked values (hints) rather than raw secrets.
- Use well-reviewed crypto from the platform. No home-made crypto, no MD5 or SHA-1 for security, no static IVs.
- Keep server-only code and keys out of client bundles.

## Robustness
- Handle every error path deliberately: return a consistent error shape, avoid leaking stack traces or internals.
- Make writes idempotent where retries can happen. Avoid race conditions with transactions or unique constraints.
- Do not trust file names, URLs, or redirects from input (path traversal, SSRF, open redirect). Allow-list destinations.

## LLM and agent code
- Treat model output and retrieved documents as untrusted. Never execute them or pass them unvalidated to tools, shells, or HTML.
- Keep user input out of system prompts where possible; limit tool permissions; do not put secrets in prompts.

## Done check
Before finishing, re-read your diff and ask for each input, "what if this is hostile?" and for each secret, "could this reach a log, a response, or the client?"
