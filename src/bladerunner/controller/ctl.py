# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``bladerunner-ctl``: the operator's command inside the controller container (D9, as decided
in c4a3). Standard library only, since the image does not ship the typer CLI:

    kubectl exec -n bladerunner-system deploy/bladerunner-controller -c controller \\
        -- bladerunner-ctl status

It talks to the controller's operator socket, which answers only the controller's own uid. In
this batch it has ``status`` only; the other commands are C18. The ``bladerunner approve`` CLI
stays on the operator's workstation. Exit 0 with the answer as JSON on stdout, 1 if the
controller cannot be reached or refuses, 2 on a usage error (argparse).
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from bladerunner.controller.server import unix_client
from bladerunner.controller.wire import RequestRefused, WireError, call

DEFAULT_SOCKET = "/run/bladerunner/control/control.sock"
DEADLINE_S = 5.0


def main(
    argv: Sequence[str] | None = None, *, connect: Callable[[], socket.socket] | None = None
) -> int:
    parser = argparse.ArgumentParser(prog="bladerunner-ctl")
    parser.add_argument("--socket", default=DEFAULT_SOCKET, type=Path)
    parser.add_argument("command", choices=["status"])
    args = parser.parse_args(argv)
    opener = connect or (lambda: unix_client(args.socket, DEADLINE_S))
    try:
        with opener() as conn:
            result = call(conn, args.command, {}, deadline_s=DEADLINE_S)
    except RequestRefused as exc:
        print(f"bladerunner-ctl: refused: {exc.code}", file=sys.stderr)
        return 1
    except (WireError, OSError) as exc:
        print(
            f"bladerunner-ctl: the controller is unreachable: {type(exc).__name__}", file=sys.stderr
        )
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0
