#!/usr/bin/env bash
# One BuildCrew run per container start (Azure Container Apps Job).
set -euo pipefail

: "${TARGET_REPO_URL:?TARGET_REPO_URL is required}"
: "${ANTHROPIC_API_KEY:?ANTHROPIC_API_KEY is required}"

git config --global user.name "BuildCrew"
git config --global user.email "buildcrew@localhost"

WORK_DIR="$(mktemp -d)"
REPO_DIR="$WORK_DIR/repo"

# Clone the target repo. With a token, clone over an authenticated URL and then
# reset the remote so the token is never left in .git/config.
if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  case "$TARGET_REPO_URL" in
    https://*) AUTH_URL="https://x-access-token:${GITHUB_TOKEN}@${TARGET_REPO_URL#https://}" ;;
    *) echo "GITHUB_TOKEN is set but TARGET_REPO_URL is not https://" >&2; exit 2 ;;
  esac
  git clone --quiet "$AUTH_URL" "$REPO_DIR"
  git -C "$REPO_DIR" remote set-url origin "$TARGET_REPO_URL"
  unset AUTH_URL
else
  git clone --quiet "$TARGET_REPO_URL" "$REPO_DIR"
fi
unset GITHUB_TOKEN

if [[ -n "${TARGET_REF:-}" ]]; then
  git -C "$REPO_DIR" checkout --quiet "$TARGET_REF"
fi

# Task spec: inline markdown via TASK_MD, else a file shipped in the image.
if [[ -n "${TASK_MD:-}" ]]; then
  TASK_FILE="$WORK_DIR/task.md"
  printf '%s\n' "$TASK_MD" > "$TASK_FILE"
else
  TASK_FILE="/app/${TASK_PATH:-tasks/example-task.md}"
fi

# Per-run config: copy crew.yaml and override the cost cap and tracing environment.
CONFIG_FILE="$WORK_DIR/crew.yaml"
cp /app/crew.yaml "$CONFIG_FILE"
RUN_MAX_USD="${RUN_MAX_USD:-5}" \
BUILDCREW_ENVIRONMENT="${BUILDCREW_ENVIRONMENT:-azure}" \
python - "$CONFIG_FILE" <<'PY'
import os, sys, yaml
path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    cfg = yaml.safe_load(f) or {}
cfg["run_max_usd"] = float(os.environ["RUN_MAX_USD"])
cfg.setdefault("tracing", {})["environment"] = os.environ["BUILDCREW_ENVIRONMENT"]
with open(path, "w", encoding="utf-8") as f:
    yaml.safe_dump(cfg, f, sort_keys=False)
PY

EXIT_CODE=0
buildcrew run --repo "$REPO_DIR" --task "$TASK_FILE" --config "$CONFIG_FILE" || EXIT_CODE=$?

SUMMARY="$(ls -1t /data/buildcrew/runs/*/RUN-SUMMARY.md 2>/dev/null | head -n 1 || true)"
if [[ -n "$SUMMARY" ]]; then
  echo "===== $SUMMARY ====="
  cat "$SUMMARY"
else
  echo "No RUN-SUMMARY.md found under /data/buildcrew/runs"
fi

echo "buildcrew exit code: $EXIT_CODE"
exit "$EXIT_CODE"
