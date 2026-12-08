FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/WiemMelki/devsecops-webmail"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WEBMAIL_DB=/app/data/webmail.db \
    WEBMAIL_LOG_DIR=/app/logs

WORKDIR /app

# Utilisateur non-root (bonne pratique de sécurité des conteneurs)
RUN useradd --create-home --uid 1000 appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .
COPY templates/ templates/
COPY static/ static/

RUN mkdir -p /app/data /app/logs && chown -R appuser:appuser /app
USER appuser

EXPOSE 5000

HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health')" || exit 1

# Gunicorn = serveur de production (remplace le serveur de développement Flask)
CMD ["gunicorn", "--workers", "1", "--threads", "8", "--bind", "0.0.0.0:5000", "app:app"]