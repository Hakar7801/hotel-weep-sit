# ==============================================================================
# Multi-Stage Hardened Dockerfile — Aegis Palace Secure Hotel System
# Phase 5: Official Base Image, Multi-stage Build, Non-Root Execution
# ==============================================================================

# Stage 1: Builder (compiles wheels without polluting final runtime)
FROM python:3.13-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /build/wheels -r requirements.txt

# Stage 2: Hardened Minimal Runtime
FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DJANGO_SETTINGS_MODULE=hotel_core.settings

# Create dedicated non-root user and group (Least Privilege)
RUN groupadd -r aegisgroup && useradd -r -g aegisgroup -d /app -s /sbin/nologin aegisuser

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/wheels /wheels
RUN pip install --no-cache-dir /wheels/* && rm -rf /wheels

COPY --chown=aegisuser:aegisgroup . /app

RUN mkdir -p /app/logs /app/staticfiles && chown -R aegisuser:aegisgroup /app/logs /app/staticfiles

USER aegisuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:8000/ || exit 1

CMD ["sh", "-c", "python manage.py migrate --noinput && python manage.py collectstatic --noinput && gunicorn hotel_core.wsgi:application --bind 0.0.0.0:8000 --workers 3 --timeout 60"]
