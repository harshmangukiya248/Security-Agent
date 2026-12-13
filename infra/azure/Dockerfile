FROM python:3.11-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git curl ca-certificates gnupg \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g @anthropic-ai/claude-code \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --shell /bin/bash crew

WORKDIR /app
COPY . /app

RUN pip install --no-cache-dir -e packages/secscout -e . \
    && mkdir -p /data \
    && chown -R crew:crew /app /data \
    && chmod +x infra/azure/entrypoint.sh

USER crew
# Runs land in /data/buildcrew/runs (see buildcrew.config.default_runs_dir).
ENV XDG_DATA_HOME=/data \
    PYTHONUNBUFFERED=1

ENTRYPOINT ["/app/infra/azure/entrypoint.sh"]
