#!/usr/bin/env bash
# Run ON THE SANDBOX as user `crew` (after `sudo -iu crew`):
#   aws s3 cp s3://<bucket>/artifacts/bootstrap.sh ~/bootstrap.sh
#   bash ~/bootstrap.sh <bucket> [https://github.com/<org>/pillarforge.git]
# Installs BuildCrew from the uploaded archive, switches the Claude Code sandbox on, and (optionally)
# clones the target repo with a read-only token you type in (never stored on disk).
set -euo pipefail

BUCKET="${1:?usage: bootstrap.sh <artifact-bucket> [repo-url]}"
REPO_URL="${2:-}"

echo "Waiting for the instance's first-boot setup (apt, node, aws cli, uv)..."
for _ in $(seq 1 90); do
  [ -f /var/lib/buildcrew-ready ] && break
  sleep 10
done
[ -f /var/lib/buildcrew-ready ] || { echo "first-boot setup did not finish; check /var/log/cloud-init-output.log"; exit 1; }

cd "$HOME"
aws s3 cp "s3://${BUCKET}/artifacts/buildcrew.tgz" buildcrew.tgz
rm -rf buildcrew
tar -xzf buildcrew.tgz
rm -f buildcrew.tgz

export PATH="$HOME/.local/bin:$PATH"
uv venv "$HOME/venv" --python 3.11
# shellcheck disable=SC1091
source "$HOME/venv/bin/activate"
cd "$HOME/buildcrew"
uv pip install -e packages/secscout -e ".[test]"

# Sandbox-specific settings: OS-level Claude Code sandbox on, small spending cap for first runs.
sed -i 's/^sandbox: false/sandbox: true/' crew.yaml
sed -i 's/^run_max_usd: .*/run_max_usd: 5.0/' crew.yaml
[ -f .env ] || cp .env.example .env
chmod 600 .env

if [ -n "$REPO_URL" ]; then
  read -rsp "Read-only Git token for ${REPO_URL} (input hidden; empty = skip clone): " TOKEN
  echo
  if [ -n "$TOKEN" ]; then
    rm -rf "$HOME/pillarforge"
    host_path="${REPO_URL#https://}"
    git clone "https://x-access-token:${TOKEN}@${host_path}" "$HOME/pillarforge"
    git -C "$HOME/pillarforge" remote set-url origin "$REPO_URL"   # do not keep the token in .git/config
    unset TOKEN
  fi
fi

cat <<'EOF'

BuildCrew is installed. Next, on this host:
  1. nano ~/buildcrew/.env     (ANTHROPIC_API_KEY, BUILDCREW_TRACE_ENDPOINT, BUILDCREW_TRACING_KEY)
  2. source ~/venv/bin/activate && cd ~/buildcrew
  3. buildcrew doctor --repo ~/pillarforge --live
  4. buildcrew trace-check
  5. buildcrew run --repo ~/pillarforge --task tasks/example-task.md
EOF
