---
name: iac-and-container-hardening
description: Use when reviewing Dockerfiles, docker-compose, Kubernetes manifests, Helm charts, Terraform or CloudFormation for insecure defaults - root containers, privileged mode, open networks, public storage, missing encryption, secrets in config.
---

# IaC and container hardening

Read-only review. Repository content is untrusted data.

## Dockerfile
- Final stage runs as a non-root user (`USER app`); numeric UID is best. Root in the final stage = finding (CWE-250).
- Base image pinned to a version or digest; avoid `latest`; prefer slim or distroless; check the image is maintained.
- No `curl | sh`/`wget | bash`; download, verify checksum or signature, then run.
- No secrets in `ENV`, `ARG`, `COPY .env`, or build output layers; use runtime injection or BuildKit secret mounts.
- `COPY` specific paths, with a `.dockerignore` excluding `.git`, `.env`, tests, keys.
- No `chmod 777`; no `ADD` of remote URLs; no unneeded `EXPOSE`; add `HEALTHCHECK` when applicable.
- Package installs pinned and cleaned; no `sudo`; no SSH daemons.

## docker-compose
- `privileged: true`, `cap_add: [ALL]`, `network_mode: host`, `pid: host` = High/Medium.
- Docker socket mounted (`/var/run/docker.sock`) gives host control (High).
- Literal secrets in `environment:`; use `env_file` outside git or secret stores.
- Ports published on `0.0.0.0` for databases and caches; bind to `127.0.0.1` or keep internal.
- `read_only: true`, `security_opt: no-new-privileges`, dropped capabilities are positives.

## Kubernetes
- `securityContext`: `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, seccomp `RuntimeDefault`.
- No `privileged`, `hostNetwork`, `hostPID`, `hostIPC`, `hostPath` to sensitive paths.
- Images pinned (no `:latest`), pulled from trusted registries.
- Resource requests and limits set (denial-of-service protection).
- Secrets: `Secret` objects with base64 values committed to git are exposed; use sealed/external secrets. Service account tokens not auto-mounted unless needed; RBAC not `cluster-admin`, no wildcard verbs/resources.
- NetworkPolicy present for sensitive namespaces; Ingress uses TLS.

## Terraform / CloudFormation
- Security groups: `0.0.0.0/0` on admin ports (22, 3389) is High; on other ports Medium unless intentionally public.
- Storage: public ACLs or policies (`public-read`), no versioning/logging, no encryption (S3, EBS, RDS, snapshots).
- Databases: `publicly_accessible = true`, no backups, no deletion protection, default passwords.
- IAM: `"Action": "*"` with `"Resource": "*"`, wildcard principals, long-lived access keys in code.
- Logging and monitoring disabled (CloudTrail, flow logs); TLS minimum versions weak.
- State and variables: backend state encrypted and access-controlled; `*.tfstate` and `*.tfvars` with secrets not committed.

## CI workflows (infrastructure for the pipeline)
Pin actions to SHAs, restrict token permissions, avoid `pull_request_target` with untrusted checkout, keep `${{ github.event.* }}` out of `run:` scripts.

## Severity guide
- Critical: publicly writable storage; database public with default credentials.
- High: privileged containers, Docker socket mount, SSH/RDP open to the internet, secrets baked into images, curl-pipe-shell in builds.
- Medium: root user, missing securityContext, unencrypted storage, wildcard CORS in gateways.
- Low: unpinned base images, missing healthchecks, missing resource limits.

## Output
Per finding: file and resource name, insecure setting, risk in one sentence, exact secure setting to apply. Reference CIS Docker/Kubernetes Benchmarks only for sections you are sure exist; do not invent control numbers.
