#!/usr/bin/env bash
# Reproducible demo bootstrap: Docker stack + wait for OpenSearch + index templates.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "==> Starting Docker Compose..."
docker compose up -d

echo "==> Waiting for OpenSearch (http://localhost:9200)..."
for _ in $(seq 1 60); do
  if curl -fsS "http://localhost:9200/_cluster/health" >/dev/null 2>&1; then
    echo "    OpenSearch is up."
    break
  fi
  sleep 2
done

echo "==> Applying index templates / indices..."
python3 scripts/setup_indices.py

echo ""
echo "Done. Next steps:"
echo "  - Dashboards:  http://localhost:5601"
echo "  - OpenSearch:  http://localhost:9200"
echo "  - Detector:    python3 detector/detector.py"
echo "  - Verify logs: docker compose exec log-generators wc -l /logs/auth-logs.jsonl"
