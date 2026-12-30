FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir uv

WORKDIR /app
COPY pyproject.toml README.md argus.config.example.json ./
COPY argus ./argus
COPY profiles ./profiles

RUN uv pip install --system --no-cache .

RUN useradd -m -u 1000 argus && mkdir -p /app/data \
    && chmod -R a+rX /app/argus /app/profiles /app/argus.config.example.json \
    && chown -R argus:argus /app/data
USER argus

EXPOSE 18520
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD curl -fsS http://127.0.0.1:18520/healthz || exit 1
CMD ["python", "-m", "argus.cli", "--config", "/app/argus.config.example.json", "serve", "--host", "0.0.0.0", "--port", "18520", "--interval", "1800"]
