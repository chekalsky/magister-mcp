ARG PYTHON_IMAGE=python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv
FROM ${PYTHON_IMAGE} AS builder

WORKDIR /app
COPY --from=uv /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src/ src/
RUN uv sync --locked --no-dev --no-editable --no-managed-python --no-cache

FROM ${PYTHON_IMAGE}

WORKDIR /app
RUN install -d -m 0700 -o 10001 -g 10001 /data /run/magister-mcp \
    && install -m 0600 -o 10001 -g 10001 /dev/null /data/.volume \
    && install -m 0600 -o 10001 -g 10001 /dev/null /run/magister-mcp/.volume
COPY --from=builder /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH" \
    MAGISTER_STATE_DIR=/data \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER 10001:10001
ENTRYPOINT ["python", "-m", "magister_mcp"]
