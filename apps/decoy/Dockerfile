# Deckhead decoy. Build context is the bundle root (it contains lib/ and apps/decoy/):
#
#   docker build -f apps/decoy/Dockerfile -t deckhead-decoy .
#
# Runs as uid 10001 with a read-only root filesystem, no capabilities and
# no-new-privileges. The only path it writes is DECOY_LOG_PATH, which must be a
# volume writable by uid 10001.

FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e AS build

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1
RUN python -m venv /venv
COPY apps/decoy/requirements.txt /tmp/requirements.txt
RUN /venv/bin/pip install --require-hashes --no-deps -r /tmp/requirements.txt \
    && /venv/bin/pip uninstall --yes pip \
    && rm -f /venv/bin/pip* /venv/bin/uvicorn

COPY lib/deckhead_bait/__init__.py lib/deckhead_bait/__main__.py /app/deckhead_bait/
COPY apps/decoy/app/ /app/app/
# The root filesystem is read-only at run time, so compile bytecode now.
RUN /venv/bin/python -m compileall -q /app /venv/lib

FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e

ENV PYTHONPATH=/app \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DECOY_LOG_PATH=/var/log/deckhead/decoy/events.json

COPY --from=build /venv /venv
COPY --from=build /app /app
RUN mkdir -p /var/log/deckhead/decoy && chown 10001:10001 /var/log/deckhead/decoy

WORKDIR /app
USER 10001:10001

# 8080/8443/8081 web, 11434/8000 LLM API, 3000 MCP, 2375 Docker API, 8787/8888 generic.
# The health port (9109) listens on loopback only and is not published.
EXPOSE 8080 8443 8081 11434 8000 3000 2375 8787 8888

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/venv/bin/python", "-m", "app.healthcheck"]

ENTRYPOINT ["/venv/bin/python", "-m", "app.main"]
