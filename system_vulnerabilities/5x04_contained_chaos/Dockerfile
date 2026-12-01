FROM python:3.11-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    make \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY requirements.txt .
RUN pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt

FROM python:3.11-slim AS runtime
LABEL org.opencontainers.image.title="Secure Python Development Environment" \
      org.opencontainers.image.description="Python 3.11 development image with least-privilege defaults" \
      org.opencontainers.image.version="1.0" \
      org.opencontainers.image.vendor="NovaTech Solutions"

# ---------------------------------------------------------------------------
# SECRETS: Never hardcode credentials (DB_PASSWORD, API_KEY, tokens, etc.)
# in this Dockerfile or in the image. They would be baked into image layers
# and visible to anyone who can pull the image.
#
# Correct ways to provide secrets at runtime:
#   1. Environment variables at runtime (recommended for simple setups):
#        docker run -e DB_HOST=myhost -e DB_USER=myuser -e DB_PASSWORD=mypass IMAGE
#   2. Mounted secret files (Docker/BuildKit secrets or bind mounts):
#        docker run -v /host/secrets:/run/secrets:ro IMAGE
#   3. A dedicated secret manager (Vault, AWS Secrets Manager, etc.)
#
# The application reads DB_HOST, DB_USER and DB_PASSWORD from the runtime
# environment; no defaults containing real credentials are set here.
# See 6-run_with_secrets.sh for a safe example of passing them.
# ---------------------------------------------------------------------------

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 --user-group appuser

WORKDIR /app
RUN mkdir -p /app/logs && chown appuser:appuser /app/logs

COPY --from=builder /wheels /wheels
COPY requirements.txt .
RUN pip install --no-cache-dir --no-index --find-links=/wheels \
    -r requirements.txt \
    && rm -rf /wheels

COPY --chown=appuser:appuser app.py ./app.py

RUN python -m pip install --no-cache-dir pylint black pytest mypy \
    && python -m venv /opt/venv \
    && chmod 0755 /opt/venv

ENV PATH="/opt/venv/bin:${PATH}"
ENV APP_LOG_FILE=/app/logs/app.log

USER appuser
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD curl -f http://localhost:5000/health || exit 1
CMD ["python", "app.py"]