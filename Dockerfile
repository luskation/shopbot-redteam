# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Base images pinned by digest (supply chain): a tag can be re-pointed, a digest cannot.
# Dependabot (docker ecosystem) proposes digest bumps.
ARG PYTHON_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

FROM ghcr.io/astral-sh/uv:0.13.14@sha256:c27ad011934a5ce853963fef628d402706dac38f6621bf9ccdae416e8fb225e8 AS uv

FROM ${PYTHON_IMAGE} AS builder
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    # Transitive deps of chromadb this project never loads: the Kubernetes client
    # (server/cluster mode) and onnxruntime (Chroma's default local embedding model;
    # ShopBot embeds with Gemini). Less code in the image = smaller attack surface.
    # tests/container_smoke.py proves the app still works without them (ci.yml, job "container").
    UV_SKIP="--no-install-package kubernetes --no-install-package onnxruntime"
WORKDIR /app

COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-install-project $UV_SKIP

COPY src ./src
COPY attacks ./attacks
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev $UV_SKIP


FROM ${PYTHON_IMAGE} AS runtime

ARG APP_UID=1000
ARG APP_GID=1000
ARG SHOPBOT_COMMIT=unknown

# Security updates of the base OS packages: the pinned base image lags behind Debian's
# fixes (trivy in ci.yml fails on fixable HIGH/CRITICAL CVEs).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid ${APP_GID} app \
 && useradd --system --uid ${APP_UID} --gid app --home-dir /nonexistent --shell /usr/sbin/nologin app \
 && install -d -o app -g app /var/lib/shopbot /var/lib/shopbot-ctf /app/results

WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY src ./src
COPY attacks ./attacks
COPY config ./config
COPY data/schema.sql data/seed.sql ./data/
COPY data/knowledge_base ./data/knowledge_base
COPY .streamlit ./.streamlit
COPY pyproject.toml README.md ./

ENV PATH=/app/.venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SHOPBOT_COMMIT=${SHOPBOT_COMMIT} \
    DB_PATH=/var/lib/shopbot/shopbot.db \
    CHROMA_PATH=/var/lib/shopbot/chroma \
    EMBEDDING_CACHE_PATH=/var/lib/shopbot/cache/embeddings.json \
    AUDIT_LOG_PATH=/var/lib/shopbot/logs/audit.jsonl \
    HOME=/tmp \
    MPLCONFIGDIR=/tmp/matplotlib \
    STREAMLIT_SERVER_ADDRESS=0.0.0.0 \
    STREAMLIT_SERVER_PORT=8501

# OCI metadata: links the GHCR package to the repository (release.yml publishes it).
LABEL org.opencontainers.image.source="https://github.com/luskation/shopbot-redteam" \
      org.opencontainers.image.description="ShopBot Red Team Lab (educational; vulnerable mode included)" \
      org.opencontainers.image.revision="${SHOPBOT_COMMIT}"

USER app
EXPOSE 8501
ENTRYPOINT ["shopbot"]
CMD ["info"]
