# ThreatDrishtiAI backend. Local-only by design: publish the port on 127.0.0.1 (see docker-compose.yml).
#
#   docker build -t threatdrishti .
#   docker run -d --name threatdrishti -p 127.0.0.1:8000:8000 -v td-data:/data threatdrishti
#   docker logs threatdrishti          # shows the one-time pairing code
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    APP_HOME=/app \
    DATABASE_URL=sqlite:////data/threat_drishti.db \
    API_TOKEN_FILE=/data/.api_token \
    RECON_MODE=fixture

WORKDIR /app
COPY requirements-runtime.txt ./
RUN pip install -r requirements-runtime.txt

# The app, the offline NVD and KEV/EPSS snapshots, and the recon fixtures. No .env, no tokens, no databases.
COPY backend/app ./backend/app
COPY data ./data
COPY evaluation/fixtures ./evaluation/fixtures
COPY packaging/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin td \
    && mkdir -p /data && chown -R td:td /data \
    && chmod 0555 /usr/local/bin/docker-entrypoint.sh
USER td
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
