#!/usr/bin/env bash
# Delete the kind-bladerunner cluster, and nothing else.
source "$(dirname "$0")/lib.sh"
resolve_tools
# kind edits the kubeconfig it is given on delete: give it a throwaway one.
"$KIND" delete cluster --name "$CLUSTER" --kubeconfig "$(native "$(scratch)")/kubeconfig"
