# syntax=docker/dockerfile:1
# ---------- Stage 1: install dependencies into a virtualenv ----------
# Base image pinned by digest (Dependabot keeps it up to date).
FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
# TLS verification stays on. Behind a TLS-inspecting proxy, pass its CA bundle as a build secret:
#   docker build --secret id=extra_ca,src=proxy-ca.pem backend
# The secret is only mounted for this step and is never stored in the image.
RUN --mount=type=secret,id=extra_ca,required=false \
    if [ -s /run/secrets/extra_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/extra_ca > /tmp/ca-bundle.pem \
      && export PIP_CERT=/tmp/ca-bundle.pem; \
    fi \
    && pip install -r requirements.txt \
    && rm -f /tmp/ca-bundle.pem \
    && python -m pip uninstall -y pip

# ---------- Stage 2: slim runtime image ----------
FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS runtime

# pip is not needed at runtime; the app runs as an unprivileged user.
RUN python -m pip uninstall -y pip \
    && useradd --create-home --uid 10001 app

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY --from=builder /opt/venv /opt/venv
WORKDIR /app
# Code stays owned by root, so the app user cannot modify it.
COPY . .

USER app
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"]

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
