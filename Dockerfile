# Analyzes saved evidence files. For `autorca k8s`, use the local install (it needs your kubectl).
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# An empty repository: analyze requires one even without a diff.
RUN git init -q /app && useradd --uid 10001 --create-home autorca && chown -R autorca /app
USER autorca
WORKDIR /data
ENTRYPOINT ["python", "/app/autorca.py"]
