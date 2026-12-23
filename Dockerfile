# Eagle-Eyes PhishGuard API image.
#
# OCR is complete in this image: tesseract-ocr with Arabic (ara) and
# English (eng) language data + the ocr extra (Pillow/pytesseract).
#
# ClamAV: the daemon runs as its own service (see docker-compose.yml);
# this image only needs network access to it via CLAMAV_HOST/CLAMAV_PORT
# (or CLAMAV_SOCKET for a shared socket). No signatures are baked in.
# YARA: optional, build with --build-arg INSTALL_YARA=1 to add the
# yara CLI + yara-python; rules ship in app/rules/.
FROM python:3.12-slim

ARG INSTALL_YARA=0

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PHISHGUARD_CASE_DB=/data/phishguard_cases.db \
    PHISHGUARD_AUDIT_LOG=/data/phishguard_audit.jsonl \
    CLAMAV_HOST=clamav \
    CLAMAV_PORT=3310

WORKDIR /srv
COPY pyproject.toml README.md ./
COPY app ./app
COPY migrations ./migrations
COPY scripts ./scripts

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      tesseract-ocr tesseract-ocr-ara tesseract-ocr-eng \
 && if [ "$INSTALL_YARA" = "1" ]; then \
      apt-get install -y --no-install-recommends yara; \
    fi \
 && rm -rf /var/lib/apt/lists/* \
 && pip install '.[api,ocr,pg,redis]' \
 && if [ "$INSTALL_YARA" = "1" ]; then pip install 'yara-python>=4.5'; fi \
 && tesseract --list-langs \
 && groupadd --system phishguard \
 && useradd --system --gid phishguard --home-dir /srv phishguard \
 && mkdir -p /data \
 && chown -R phishguard:phishguard /srv /data

USER phishguard
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
