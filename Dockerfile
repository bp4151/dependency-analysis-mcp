# syntax=docker/dockerfile:1

# --- build dependencies (has pip, shells) ---
# cgr.dev/chainguard/python:latest-dev — index digest (multi-arch), pin with: docker buildx imagetools inspect cgr.dev/chainguard/python:latest-dev --format "{{.Manifest.Digest}}"
FROM cgr.dev/chainguard/python@sha256:770e5a8712f63e81753ff2e8c0ed0e88e1cf06c103628c7e6b1277375cbb412e AS builder

USER root
WORKDIR /app

RUN python -m venv /app/venv \
    && /app/venv/bin/pip install --no-cache-dir --upgrade pip

COPY pyproject.toml .
COPY dependency_analysis_mcp ./dependency_analysis_mcp
COPY LICENSE .
COPY README.md .

RUN /app/venv/bin/pip install --no-cache-dir .

# --- minimal runtime (distroless-style, no shell) ---
# cgr.dev/chainguard/python:latest — index digest (multi-arch), pin with: docker buildx imagetools inspect cgr.dev/chainguard/python:latest --format "{{.Manifest.Digest}}"
FROM cgr.dev/chainguard/python@sha256:b61933c15b9c2e9bc7d7913f7ccf97beb766b0b8b2f51fb08bfeef153f8bdf7e AS runtime

WORKDIR /app

COPY --from=builder --chown=nonroot:nonroot /app/venv /app/venv

USER nonroot:nonroot

ENV PATH="/app/venv/bin:${PATH}"
# Fly.io sets PORT at runtime; default matches fly.toml internal_port for local runs.
ENV PORT=8080
ENV FASTMCP_HOST=0.0.0.0

EXPOSE 8080

ENTRYPOINT ["/app/venv/bin/python", "-m", "dependency_analysis_mcp.server"]
