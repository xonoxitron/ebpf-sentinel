#!/usr/bin/env bash
# Trigger for DEMO-TMP-ECHO-001 (examples/config/custom-rule-lab.yaml).
set -euo pipefail

TMPDIR_LAB="$(mktemp -d /tmp/sentinel-echo-lab.XXXXXX)"
trap 'rm -rf "$TMPDIR_LAB"' EXIT

DEMO="$TMPDIR_LAB/echo"
cp /bin/echo "$DEMO"
"$DEMO" "ebpf-sentinel lab"
echo "Triggered custom rule DEMO-TMP-ECHO-001."
