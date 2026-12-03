FROM python:3.15-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c AS build
WORKDIR /build
ENV UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=/opt/venv UV_PYTHON_DOWNLOADS=never \
    UV_SYSTEM_CERTS=true UV_NO_CACHE=true PIP_CERT=/etc/ssl/certs/ca-certificates.crt
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/certs/ca-certificates.crt pip install --no-cache-dir uv==0.13.9
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/certs/ca-certificates.crt uv sync --locked --no-dev --no-install-project
COPY smartfirewall-backend/src/ smartfirewall-backend/src/
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/certs/ca-certificates.crt uv sync --locked --no-dev --no-editable

FROM python:3.15-slim-bookworm@sha256:498829c717b1e59fc42f0e7865eafe4e04ca0f70a3769d4ae70ba218df54507c
RUN groupadd --gid 10001 app && useradd --uid 10001 --gid app --no-create-home app \
    && install -d -o app -g app /app /data
COPY --from=build /opt/venv /opt/venv
COPY --chmod=755 scripts/serve-firewall-api.sh /app/serve.sh
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ENABLE_EDGE_OPERATIONS=false \
    DB_PATH=/data/smartfirewall.db
WORKDIR /app
USER app
EXPOSE 5000
HEALTHCHECK --interval=20s --timeout=3s --start-period=5s \
    CMD ["python", "-c", "from urllib.request import urlopen; urlopen('http://127.0.0.1:5000/api/ready', timeout=2).close()"]
CMD ["/app/serve.sh"]
