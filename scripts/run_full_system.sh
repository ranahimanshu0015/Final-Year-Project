#!/usr/bin/env bash
# One-command reproducible run:
# - Starts Docker services (OpenSearch, Dashboards, Fluent Bit, log-generators)
# - Waits for OpenSearch health
# - Applies index templates
# - Starts detector in foreground (Ctrl+C to stop detector)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Starting Docker Compose services..."
docker compose up -d

echo "==> Waiting for OpenSearch (http://localhost:9200)..."
for _ in $(seq 1 90); do
  if curl -fsS "http://localhost:9200/_cluster/health" >/dev/null 2>&1; then
    echo "    OpenSearch is up."
    break
  fi
  sleep 2
done

echo "==> Applying index templates and alerts index..."
python3 scripts/setup_indices.py

echo ""
echo "==> Full stack is ready."
echo "    Dashboards: http://localhost:5601"
echo "    OpenSearch: http://localhost:9200"
echo ""
echo "==> Starting detector in foreground..."
echo "    Stop detector with Ctrl+C (containers continue running)."
python3 detector/detector.py

