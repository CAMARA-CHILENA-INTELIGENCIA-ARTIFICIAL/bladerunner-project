#!/usr/bin/env bash
# Delete the br-spike cluster (and nothing else).
source "$(dirname "$0")/lib.sh"
[ "$CLUSTER" = "br-spike" ] || die "down.sh only deletes br-spike"
"$KIND" delete cluster --name "$CLUSTER"
