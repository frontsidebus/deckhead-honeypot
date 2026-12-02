# Deckhead console - Starlette/uvicorn/httpx, no build step for the front end.
# Build context is the bundle root (it needs lib/ and apps/console/):
#   docker build -f apps/console/Dockerfile -t deckhead-console .
# Base pinned by digest (python:3.13-alpine), dependencies by version and wheel hash.
ARG BASE=python:3.13-alpine@sha256:79e7a9b9ff1cbceff819f856fb374477792a5967759d94df266de7b7b4120e6f

FROM ${BASE} AS build
COPY apps/console/requirements.txt /tmp/requirements.txt
RUN python -m venv /venv \
 && /venv/bin/pip install --no-cache-dir --disable-pip-version-check --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
 && find /venv -name '__pycache__' -prune -exec rm -rf {} + \
 && rm -rf /venv/lib/python3.13/site-packages/pip* /venv/bin/pip*

FROM ${BASE}
ENV PATH=/venv/bin:$PATH PYTHONPATH=/srv:/srv/lib PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY --from=build /venv /venv
COPY lib/ /srv/lib/
COPY apps/console/app/ /srv/deckhead_console/
RUN addgroup -S -g 10001 console && adduser -S -D -H -u 10001 -G console console \
 && python -m compileall -q /srv /venv/lib/python3.13/site-packages
USER 10001:10001
WORKDIR /srv
EXPOSE 3300
CMD ["python", "-m", "deckhead_console.main"]
