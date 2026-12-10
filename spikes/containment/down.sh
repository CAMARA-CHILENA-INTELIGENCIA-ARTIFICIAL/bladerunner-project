#!/usr/bin/env bash
# Delete the br-spike cluster (and nothing else).
source "$(dirname "$0")/lib.sh"
[ "$CLUSTER" = "br-spike" ] || die "down.sh only deletes br-spike"
# kind edits the kubeconfig it is given on delete: give it a throwaway one.
"$KIND" delete cluster --name "$CLUSTER" --kubeconfig "$(mktemp -d "${TMPDIR:-/tmp}/br-kind-XXXXXX")/kubeconfig"
