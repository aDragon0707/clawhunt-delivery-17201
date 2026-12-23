FROM python:3.12.9-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EMR_HOME=/workspace \
    EMR_DB_PATH=/workspace/data/medvault.db \
    EMR_KEYRING_PATH=/workspace/data/keyring.json \
    EMR_EXPORTS_DIR=/workspace/data/exports \
    EMR_ATTACHMENTS_DIR=/workspace/data/attachments \
    EMR_LOG_PATH=/workspace/data/logs/emr_app.log

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash \
        ca-certificates \
        git \
        patch \
        sqlite3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm -f /tmp/requirements.txt

COPY workspace/ /workspace/

RUN mkdir -p /workspace/data/exports /workspace/data/attachments /workspace/data/logs /logs/verifier \
    && python /workspace/scripts/init_db.py --force

CMD ["bash"]
