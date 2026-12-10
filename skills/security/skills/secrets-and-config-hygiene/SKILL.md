---
name: secrets-and-config-hygiene
description: Use when looking for credentials in code, git history, env files, CI config, containers and client bundles, or when reviewing configuration for unsafe defaults. Covers detection, safe handling of found secrets, and rotation guidance.
---

# Secrets and configuration hygiene

## Handling rule number one
A secret you find is itself sensitive. Never print, log, copy into a report or paste into a prompt.
Refer to it as `file:line` plus a type ("AWS access key ID") and, if needed, the first 4 characters.
Reports store a hash fingerprint, not the value.

## Where to look
1. Working tree: source files, config (`*.yml`, `*.json`, `*.toml`, `*.ini`), notebooks, docs, test fixtures, scripts.
2. Env files: `.env`, `.env.*`, `*.env`. Tracked by git? Is `.env` in `.gitignore`? `.env.example` must hold placeholders only.
3. Git history: a secret removed in a later commit is still exposed (`git log -p --all`). Count it as exposed.
4. Containers: `ENV`/`ARG` values, `COPY .env`, secrets in image layers, `docker-compose` literals.
5. CI/CD: workflow files, pipeline variables echoed to logs, tokens in URLs, `pull_request_target` using secrets.
6. Client bundles: framework public prefixes (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`) holding secret-named values; `"use client"` modules importing service-role or admin clients.
7. Infrastructure code: Terraform state, `tfvars`, Helm values, Kubernetes `Secret` manifests with base64 (that is encoding, not encryption).
8. Backups and artifacts: `*.bak`, `*.sql` dumps, `*.pem`, `*.p12`, `id_rsa`, `credentials`, `.npmrc`, `.pypirc`, `.netrc`.

## What counts as a credential
Cloud keys (AWS `AKIA`/`ASIA` IDs, service-account JSON), API keys and tokens (GitHub, Slack, Stripe live keys, LLM providers), private keys (PEM blocks), database URLs with passwords, JWT signing secrets, session secrets, OAuth client secrets, webhook secrets, passwords in config.
Not credentials: placeholders (`your-api-key-here`, `changeme`, `<token>`), public keys, publishable keys, hashes of public data, test fixtures that are visibly fake.

## Configuration smells
- `DEBUG=True`, `ALLOWED_HOSTS=['*']`, wildcard CORS, cookies without Secure/HttpOnly/SameSite.
- Default admin credentials, sample accounts, open admin routes.
- Verbose errors/stack traces enabled in production settings.
- Services bound to `0.0.0.0` with no auth, databases or caches reachable from the internet.

## Severity guide
- Critical: live private key or cloud root key in the repo or history; live payment secret.
- High: live API token, DB credentials, env file tracked in git, secret in a public client bundle.
- Medium: secret-like value that cannot be confirmed live, secret in test code, missing `.gitignore` rule for env files.
- Low: placeholder that looks real, commented-out old credential.

## Remediation text to give
1. Revoke or rotate first; assume exposure from the first commit that contained it.
2. Remove from the tree; load from environment or a secret manager (cloud secret store, Vault, CI secrets).
3. Purge history only after rotation (`git filter-repo`), and tell collaborators to re-clone.
4. Add prevention: `.gitignore` entries, a pre-commit secret scan, CI secret scanning, push protection.
5. Scope credentials to least privilege and give them an expiry.

## Output
Findings with type, location, exposure surface (tree, history, client bundle, image), and rotation steps. No values.
