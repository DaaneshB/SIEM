# syntax=docker/dockerfile:1
#
# One image, two processes: the collector (`soc-ingest listen`) and the
# dashboard. They are the same wheel with different commands, so they are the
# same image -- two images would mean two builds of one package and a way for
# them to end up at different versions, which is the problem the rest of this
# change is about.
#
# What is NOT in here, deliberately:
#
#   * **The event store.** It is state. It lives on a volume at /var/lib/soc,
#     and `SOC_STORE_PATH` points there. A store baked into a layer would be
#     reset by every `docker run` and shared by every operator who pulled the
#     image -- including whatever traffic happened to be in it at build time,
#     which is the leak `.gitignore` already refuses for the same reason.
#   * **`samples/`.** Those logs are test fixtures. They exist so the test
#     suite and a first-run demo have something to read; an image that
#     backfills them starts the dashboard with 22 invented events that look
#     exactly like real ones. If you want the demo data, `docker compose run`
#     the collector with the repository mounted and backfill explicitly.
#   * **`node_modules/` and `dashboard-ui/src`.** Build inputs. The UI is
#     compiled in the first stage and only the emitted bundle is copied
#     forward -- ~1 MB of JS and CSS instead of a 200 MB dependency tree with
#     a toolchain in it.
#   * **`tests/`, `socd/`, `IPS/`, `CLI_lab/`, `docs/`.** None of it runs here.
#   * **A compiler, `npm`, or the `build` module.** The final stage installs
#     wheels and nothing else; `--only-binary=:all:` makes that a failure
#     rather than a silent fallback to a source build.
#
# Bases are pinned by digest, and the digests were read from the registry
# rather than written from memory. The tag beside each one is a comment for
# humans: the digest is what Docker resolves.

# --------------------------------------------------------------------------
# 1. The React dashboard UI.
# --------------------------------------------------------------------------
# Node is here and only here. Vite writes its output outside dashboard-ui/
# (`outDir: ../soc_core/dashboard/static/ui`), so the destination has to
# exist before `npm run build` -- which also runs scripts/check-bundle.mjs
# against the emitted tree, so a build that produces nothing fails this
# stage instead of producing an image whose dashboard quietly falls back to
# the legacy page.
FROM node:22.23.4-bookworm-slim@sha256:de170b39439eb0e5a3444ad7d60b015614a381e10fecae2e30ec9e735122f38d AS ui

WORKDIR /src/dashboard-ui

# Lockfile first, so a source-only change does not re-resolve dependencies.
COPY dashboard-ui/package.json dashboard-ui/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY dashboard-ui/ ./
RUN mkdir -p /src/soc_core/dashboard/static \
 && npm run build

# --------------------------------------------------------------------------
# 2. The wheel.
# --------------------------------------------------------------------------
FROM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS build

WORKDIR /src

# Unpinned on purpose rather than by omission: these three have never been
# resolved inside this image, because it has not been built yet (no Docker in
# the environment this was written in). Pinning versions nobody has installed
# would be a pin to numbers chosen from memory. First successful build:
# record what resolved here and pin it -- `pip freeze` in this stage.
RUN pip install --no-cache-dir build "setuptools>=68" wheel

COPY pyproject.toml setup.py LICENSE ./
COPY soc_core ./soc_core
# setup.py copies these into the wheel as soc_core/rules. Without them the
# installed mappers found no rules and classified every request as benign.
COPY rules ./rules
# The bundle from stage 1, landing where setuptools' package-data glob
# (`dashboard/static/**/*`) will pick it up.
COPY --from=ui /src/soc_core/dashboard/static/ui ./soc_core/dashboard/static/ui

# --no-isolation: setuptools and wheel are already installed above, and the
# alternative downloads them again into a throwaway venv on every build.
RUN python -m build --wheel --no-isolation --outdir /dist \
 && python -c "import sys, pathlib, zipfile; w=list(pathlib.Path('/dist').glob('*.whl')); sys.exit(0 if len(w)==1 and any(n.startswith('soc_core/rules/') and n.endswith('.yml') for n in zipfile.ZipFile(w[0]).namelist()) else 1)"

# --------------------------------------------------------------------------
# 3. Runtime.
# --------------------------------------------------------------------------
FROM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime

# No version label written here. The version has one home (soc_core/version.py)
# and this file is not it; tag and label from the package at build time:
#   V=$(python -c "import soc_core.version as v; print(v.__version__)")
#   docker build -t soc-platform:$V --label org.opencontainers.image.version=$V .
LABEL org.opencontainers.image.title="soc-platform" \
      org.opencontainers.image.description="OCSF collector and unified SOC dashboard" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

# The store is the volume, never the layer.
ENV SOC_STORE_PATH=/var/lib/soc/soc_events.db

# Machine-readable logs by default in a container: nothing is attached to this
# terminal, the output goes to the engine's log driver, and the logging module
# supports it (soc_core/logging.py, VALID_FORMATS).
ENV SOC_LOG_LEVEL=INFO SOC_LOG_FORMAT=json

# System account, fixed uid so the volume's ownership survives a rebuild.
# /var/lib/soc is created and chowned here: a named volume mounted over an
# existing directory inherits that directory's ownership on first use, which
# is what lets an unprivileged process write to it without a chown at boot.
# openssh-client: `soc-ingest collect` shells out to ssh to fetch the VPS logs.
# Without it the `puller` service could not run in this image at all.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10001 soc \
 && useradd --system --uid 10001 --gid soc --home-dir /var/lib/soc \
            --shell /usr/sbin/nologin soc \
 && mkdir -p /var/lib/soc \
 && chown soc:soc /var/lib/soc

# The wheel is mounted, not copied: a COPY would leave it in a layer of the
# published image forever. Extras: dashboard (Flask), detect (PyYAML, for the
# rule loader the backtest commands use), server (gunicorn), geoip (threat map).
RUN --mount=type=bind,from=build,source=/dist,target=/dist \
    pip install --no-cache-dir --only-binary=:all: \
        "$(ls /dist/soc_core-*.whl)[dashboard,detect,server,geoip]"

USER soc
WORKDIR /var/lib/soc

# 5100 dashboard, 5140 collector. Documentation, not a published port --
# docker-compose.yml binds both to loopback on the host.
EXPOSE 5100 5140

# Liveness, against the endpoint that exists for it. /healthz is
# unauthenticated by design (soc_core/dashboard/app.py:
# UNAUTHENTICATED_PATHS) and touches nothing but the process, so a locked
# store cannot turn into a restart loop -- /readyz is the one that answers
# whether the store is usable, and it is deliberately not what restarts this
# container. The request is made from inside the container, so its peer is
# loopback and it is allowed even when SOC_DASHBOARD_TOKEN is set.
#
# No curl or wget in this image: a liveness probe is not a reason to install
# an HTTP client, and the interpreter already here can do it.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import json,sys,urllib.request; r=urllib.request.urlopen('http://127.0.0.1:5100/healthz', timeout=3); sys.exit(0 if r.status==200 and json.load(r).get('status')=='ok' else 1)"]

# The dashboard under gunicorn, which is what app.py's own docstring says to
# run for anything that is not a loopback console -- and a container is not a
# loopback console. One worker: each worker holds its own SQLite connections
# and its own stream-client accounting, so a second worker would silently
# double MAX_STREAM_CLIENTS and split the stream metrics. Threads are how
# concurrency is added here.
#
# `--timeout 0` disables the worker timeout, which is not laziness: /api/stream
# is a server-sent-event stream that is meant to stay open for hours, and a
# gthread worker's timeout counts a long-lived request as a hung one and kills
# the worker under it. The cost is stated rather than hidden -- a genuinely
# wedged worker is never recycled either, and the thing that notices is the
# healthcheck above.
#
# Threads must stay well above SOC_DASHBOARD_STREAM_CLIENTS. Each SSE stream
# holds a thread for its whole lifetime, so with threads == stream cap (8 and
# 8, as this shipped) eight open tabs took every thread and /healthz, the API
# and the cap's own 503 all hung. 16 threads against a cap of 8 leaves half for
# everything else.
#
# The collector overrides this with `soc-ingest listen`; see
# docker-compose.yml.
CMD ["gunicorn", "--workers", "1", "--threads", "16", "--timeout", "0", \
     "--bind", "0.0.0.0:5100", "soc_core.dashboard.app:app"]
