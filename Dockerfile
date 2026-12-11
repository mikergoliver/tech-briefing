FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends tzdata ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir feedparser==6.0.11

COPY briefing.py /app/briefing.py
COPY feeds.json /app/feeds.json

RUN mkdir -p /data

HEALTHCHECK --interval=60s --timeout=5s --start-period=15s --retries=3 \
  CMD python3 -c "import pathlib, time; p=pathlib.Path('/data/heartbeat'); assert p.exists() and (time.time() - p.stat().st_mtime) < 120"

CMD ["python3", "/app/briefing.py", "--daemon"]
