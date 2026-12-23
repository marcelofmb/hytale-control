FROM eclipse-temurin:25-jre AS java-runtime

FROM python:3.12-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    JAVA_HOME=/opt/java/openjdk \
    PATH="/opt/java/openjdk/bin:${PATH}" \
    SERVER_DATA_DIR=/server-data

COPY --from=java-runtime /opt/java/openjdk /opt/java/openjdk

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1000 hytale \
    && useradd --uid 1000 --gid 1000 --home-dir /app --shell /usr/sbin/nologin hytale \
    && mkdir -p /app /server-data/worlds /server-data/plugins /server-data/configs /server-data/backups /server-data/logs /server-data/.hytale-control \
    && chown -R root:root /app \
    && chown -R hytale:hytale /server-data

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Keep application code root-owned (read-only to the non-root runtime user).
COPY --chown=root:root app/ /app/app/
COPY --chown=root:root static/ /app/static/

USER hytale:hytale

EXPOSE 8080/tcp
EXPOSE 5520/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=3)"]

CMD ["python3", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-server-header", "--ws-max-size", "65536"]
