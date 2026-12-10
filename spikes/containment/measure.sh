#!/usr/bin/env bash
# Run one measurement case of the spike (D20: cluster measurement, no red test)
# with the pinned kubectl and the guarded, isolated kubeconfig of lib.sh.
# Usage: bash spikes/containment/measure.sh <case> [run_spike.py options]
# Cases: deployment, hpa, netpol, gitops, suspend_sigstop, suspend_freeze.
# Results: results/<date>-<host>.json and .md (host defaults to "local-kind").
source "$(dirname "$0")/lib.sh"
use_cluster
if [ "${1:-}" = "gitops" ]; then
  # Always the verified download of the pinned archive (never an unverified $FLUX).
  FLUX="$(tool flux flux-linux-amd64.tar.gz "")"
  export FLUX
fi
"$PY" -I "$SPIKE_DIR/run_spike.py" "$@"
