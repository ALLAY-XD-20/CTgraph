FROM python:3.14-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends openssl libssl3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY sdk/python /app/sdk/python
COPY apps/web /app/apps/web

ENV PYTHONPATH=/app/sdk/python
ENV TIMESWAP_PORT=8080

RUN useradd --create-home --shell /usr/sbin/nologin timeswap \
    && mkdir -p /app/data/chunks && chown -R timeswap:timeswap /app/data
USER timeswap

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health').read()"
CMD ["python3", "/app/apps/web/server.py"]
