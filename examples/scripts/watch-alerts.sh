#!/usr/bin/env bash
# Tail NDJSON sink and print alerts (requires jq).
set -euo pipefail

PATH_NDJSON="${1:-/var/log/sentinel/events.ndjson}"

if ! command -v jq >/dev/null 2>&1; then
  echo "jq is required: sudo apt-get install -y jq"
  exit 1
fi

if [[ ! -f "$PATH_NDJSON" ]]; then
  echo "Waiting for $PATH_NDJSON to be created by sentinel..."
fi

echo "Watching alerts in $PATH_NDJSON (Ctrl-C to stop)"
tail -n 0 -F "$PATH_NDJSON" 2>/dev/null | jq -c 'select(.record_type == "alert") | .data | {rule_id, severity, title, event: {kind, comm, parent_comm, path, pid}}'
