# syntax=docker/dockerfile:1.7

# =============================================================================
# Stage 1: Builder - install runtime (and optional ML) dependencies into /opt/venv
# =============================================================================
FROM python:3.11-slim AS builder

ARG INSTALL_ML=false
ARG INSTALL_ONNX=false

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY pyproject.toml README.md LICENSE requirements.txt ./
COPY gateway ./gateway
COPY guard_core ./guard_core
COPY mcp_scanner ./mcp_scanner
COPY mcp_proxy ./mcp_proxy
COPY agent_hooks ./agent_hooks
COPY benchmark ./benchmark
COPY redteam ./redteam

RUN pip install --upgrade pip \
    && if [ "$INSTALL_ML" = "true" ]; then \
         pip install ".[ml]" && python -m spacy download en_core_web_sm; \
       elif [ "$INSTALL_ONNX" = "true" ]; then \
         pip install ".[onnx]"; \
       else \
         pip install .; \
       fi

# =============================================================================
# Stage 2: Runtime - minimal non-root production image
# =============================================================================
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    GATEWAY_HOST=0.0.0.0 \
    GATEWAY_PORT=8000 \
    RULES_FILE_PATH=/app/config/rules.yaml \
    AUDIT_DB_PATH=/app/data/audit.db

WORKDIR /app

# Create non-root user and runtime directories
RUN groupadd --system --gid 10001 appgroup \
    && useradd --system --uid 10001 --gid appgroup --home /app --shell /usr/sbin/nologin appuser \
    && mkdir -p /app/config /app/data \
    && chown -R appuser:appgroup /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=appuser:appgroup config ./config
COPY --chown=appuser:appgroup gateway ./gateway
COPY --chown=appuser:appgroup guard_core ./guard_core
COPY --chown=appuser:appgroup mcp_scanner ./mcp_scanner
COPY --chown=appuser:appgroup mcp_proxy ./mcp_proxy
COPY --chown=appuser:appgroup agent_hooks ./agent_hooks
COPY --chown=appuser:appgroup benchmark ./benchmark
COPY --chown=appuser:appgroup redteam ./redteam

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "gateway.main:app", "--host", "0.0.0.0", "--port", "8000"]
