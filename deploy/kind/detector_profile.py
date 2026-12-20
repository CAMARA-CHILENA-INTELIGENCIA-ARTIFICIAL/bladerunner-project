# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The detector profile of the arena with the direct addresses of this cluster's API server.

``up.sh`` gives the endpoint slices of the ``kubernetes`` Service on standard input and the profile's
file as the argument. kind gives its node an address of its own in each cluster, so no file of the
repository says it. Without an address nothing is written and the exit is not 0."""

from __future__ import annotations

import ipaddress
import json
import sys


def main() -> None:
    with open(sys.argv[1], encoding="utf-8") as file:
        profile = json.load(file)
    found = {
        (str(ipaddress.ip_address(address)), int(port["port"]))
        for one in json.load(sys.stdin)["items"]
        for endpoint in one["endpoints"]
        for address in endpoint["addresses"]
        for port in one["ports"]
    }
    if not found:
        raise SystemExit("the API server of this cluster has no endpoint")
    direct = [{"dst": dst, "port": port} for dst, port in sorted(found)]
    profile["apiserver_direct_endpoints"] = direct
    print(json.dumps(profile, indent=2))


if __name__ == "__main__":
    main()
