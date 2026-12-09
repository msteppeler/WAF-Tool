FROM python:3.12-slim

# Python 3.12 wird bis Oktober 2028 mit Sicherheitsupdates versorgt (3.10 ist seit Oktober 2026 ohne Support).
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WAF_MONITOR_DB_PATH=/data/waf_monitor.db

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Kein Root im Container: eigener Systembenutzer, /data ist das beschreibbare Datenverzeichnis
# (SQLite-Datenbank und .secret_key) - als Volume einbinden, damit die Daten Neustarts ueberleben.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir /data && chown 10001:10001 /data
COPY . .
USER 10001

EXPOSE 8000
# Genau EIN Worker: die Sitzungen (inkl. NITRO-Token) liegen im Speicher dieses Prozesses (security.py).
# Parallelitaet ueber Threads.
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "4", "--timeout", "120", "app:app"]
