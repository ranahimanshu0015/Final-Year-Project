#!/usr/bin/env bash
# Build a timestamped evaluation evidence bundle for report/viva appendices.
# Outputs under evidence/<timestamp>/:
# - summary.txt
# - evaluation_metrics_stdout.txt
# - evaluation_metrics.json
# - replay_backtest_stdout.txt
# - index_counts.json
# - examiner_mode_report.json
# - examiner_mode_report.md
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/evidence/$TS"
mkdir -p "$OUT_DIR"

echo "==> Evidence pack output: $OUT_DIR"

{
  echo "Evidence pack timestamp (UTC): $TS"
  echo "Workspace: $ROOT"
  echo "OpenSearch: ${OPENSEARCH_HOST:-http://localhost:9200}"
  echo "Dashboards: http://localhost:5601"
  echo "Git commit:"
  git rev-parse HEAD
  echo ""
} > "$OUT_DIR/summary.txt"

echo "==> Running evaluation metrics report..."
python3 scripts/evaluation_metrics_report.py \
  --json-out "$OUT_DIR/evaluation_metrics.json" \
  > "$OUT_DIR/evaluation_metrics_stdout.txt" 2>&1

echo "==> Running replay backtest..."
python3 scripts/replay_backtest.py \
  > "$OUT_DIR/replay_backtest_stdout.txt" 2>&1 || true

echo "==> Capturing index counts snapshot..."
curl -sS "http://localhost:9200/_cat/indices/auth-logs-*,device-logs-*,network-logs-*,alerts-*,detector-metrics-*?format=json" \
  > "$OUT_DIR/index_counts.json"

echo "==> Building examiner-mode report..."
python3 scripts/examiner_mode_report.py \
  --json-out "$OUT_DIR/examiner_mode_report.json" \
  --md-out "$OUT_DIR/examiner_mode_report.md" \
  >> "$OUT_DIR/evaluation_metrics_stdout.txt" 2>&1

{
  echo "Files generated:"
  ls -1 "$OUT_DIR"
} >> "$OUT_DIR/summary.txt"

echo "Done. Evidence bundle ready at:"
echo "  $OUT_DIR"
