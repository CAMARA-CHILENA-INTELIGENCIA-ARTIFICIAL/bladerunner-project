#!/usr/bin/env bash
# Run one measurement case of the spike (D20: cluster measurement, no red test)
# with the pinned kubectl and the guarded, isolated kubeconfig of lib.sh.
# Usage: bash spikes/containment/measure.sh <deployment|hpa|netpol> [run_spike.py options]
# Results: results/<date>-<host>.json and .md (host defaults to "local-kind").
source "$(dirname "$0")/lib.sh"
use_cluster
"$PY" -I "$SPIKE_DIR/run_spike.py" "$@"
