#!/usr/bin/env bash
# Safe trigger for bundled rule T1574.006-001 (exec from /tmp).
set -euo pipefail

TMPDIR_DEMO="$(mktemp -d /tmp/sentinel-demo.XXXXXX)"
trap 'rm -rf "$TMPDIR_DEMO"' EXIT

DEMO="$TMPDIR_DEMO/ls-demo"
cp /bin/ls "$DEMO"
"$DEMO" --version >/dev/null
echo "Triggered writable staging exec (T1574.006-001)."
echo "Check sentinel stderr or NDJSON for the alert."
