# PenRep API (FastAPI). Built by docker-compose.yml in the repository root.
ARG PYTHON_VERSION=3.15
FROM python:${PYTHON_VERSION}-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    XDG_CACHE_HOME=/opt/cache \
    AI_RUNTIME_DIR=/data/copilot-runtime

# DejaVu fonts: PDF reports and Burp-style evidence screenshots. LibreOffice converts the (custom) Word template to PDF.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates fonts-dejavu-core fonts-liberation libstdc++6 libreoffice-writer-nogui \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --home-dir /home/penrep penrep

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

# Download the Copilot runtime now, so the container doesn't fetch it on the first AI request
RUN python -c "from copilot._cli_download import download_cli; print(download_cli())" \
    && chown -R penrep:penrep /opt/cache

COPY app ./app
RUN mkdir -p /data/copilot-runtime && chown penrep:penrep /data/copilot-runtime

USER penrep
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"

# One worker: retest jobs, login-flow sessions and rate limits are kept in process memory.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
