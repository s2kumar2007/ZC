# Dwarpal judging container (broker contract, section 8).
#
#   docker build -t dwarpal .
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/data \
#     dwarpal
#
# CPU only. Every dependency is installed at build time; nothing is downloaded at run time (no internet needed).
# Serves MCP on 0.0.0.0:8200/mcp and the SOC dashboard on 0.0.0.0:8200/dashboard.
# Audit log: /data/audit.jsonl with sidecars /data/audit.jsonl.head (signed head) and /data/audit.jsonl.pub.
# The private signing key stays inside the container (/var/lib/dwarpal), never in the collected volume.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY dwarpal ./dwarpal
COPY policies ./policies
COPY examples ./examples
RUN uv sync --frozen --no-dev && mkdir -p /data /var/lib/dwarpal

ENV SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    SENTINEL_CATALOG_DIR=/catalog \
    DWARPAL_POLICY=/app/policies/dwarpal.yaml \
    DWARPAL_AUDIT_LOG=/data/audit.jsonl \
    DWARPAL_AUDIT_KEY=/var/lib/dwarpal/signing.key \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"

VOLUME /data
EXPOSE 8200
CMD ["dwarpal", "serve"]
