FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin mah

COPY requirements/docker.lock /tmp/docker.lock
RUN pip install --require-hashes --only-binary=:all: --no-deps -r /tmp/docker.lock

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-deps --no-build-isolation .

USER mah

EXPOSE 8710 8711

HEALTHCHECK --interval=2s --timeout=2s --start-period=3s --retries=20 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/health' % os.environ.get('MAH_PORT', '8710'), timeout=1)"]

ENTRYPOINT ["python", "-m", "mcp_abuse_harness.demo"]
