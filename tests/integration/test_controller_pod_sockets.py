# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The two local sockets of the controller pod on kind-bladerunner (ADR-014 as amended on
2026-12-10; c4a3 concern 8): the engine reaches the resolver socket through its read-only
mount, the socket is 0660 in the pod's fsGroup, and only the engine's uid is answered."""

from __future__ import annotations

import json
import secrets

import pytest

from tests.integration.cluster import AGENTS, Cluster, cchia_is_on
from tests.integration.conftest import Pods

pytestmark = pytest.mark.integration

RESOLVER_SOCKET = "/run/bladerunner/resolver/resolver.sock"
ENGINE_SOCKET = "/run/bladerunner/engine/engine.sock"
CONTROLLER_UID, ENGINE_UID, FS_GROUP = 10001, 10002, 10000

# Run inside a container of the pod with the image's own code: one request on a socket, the
# answer (or the refusal) as one JSON line.
_ASK = """
import json, sys
from pathlib import Path
from bladerunner.controller.server import unix_client
from bladerunner.controller.wire import RequestRefused, WireError, call
path, op, args = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
try:
    with unix_client(Path(path), 5.0) as conn:
        print(json.dumps({"result": call(conn, op, args, deadline_s=5.0)}))
except RequestRefused as exc:
    print(json.dumps({"refused": exc.code}))
except (WireError, OSError) as exc:
    print(json.dumps({"dropped": type(exc).__name__}))
"""

_STAT = """
import json, os, stat, sys
info = os.stat(sys.argv[1])
folder = os.statvfs(os.path.dirname(sys.argv[1]))
print(json.dumps({
    "socket": stat.S_ISSOCK(info.st_mode), "mode": stat.S_IMODE(info.st_mode),
    "uid": info.st_uid, "gid": info.st_gid, "me": os.getuid(), "groups": os.getgroups(),
    "read_only_mount": bool(folder.f_flag & os.ST_RDONLY),
}))
"""


def _ask(cluster: Cluster, container: str, path: str, op: str, args: object) -> dict[str, object]:
    done = cluster.exec(container, "python", "-I", "-c", _ASK, path, op, json.dumps(args))
    answer = json.loads(done.stdout)
    assert type(answer) is dict
    return answer


def _stat(cluster: Cluster, container: str, path: str) -> dict[str, object]:
    answer = json.loads(cluster.exec(container, "python", "-I", "-c", _STAT, path).stdout)
    assert type(answer) is dict
    return answer


def test_the_engine_reaches_the_resolver_socket_on_its_read_only_mount(
    cluster: Cluster, pods: Pods
) -> None:
    """connect() needs no write access to the folder: the engine mounts it read-only and still
    gets the uid the controller reads with its token."""
    name = f"it-{secrets.token_hex(4)}"
    uid = pods.create(name)
    seen = _stat(cluster, "engine", RESOLVER_SOCKET)
    assert seen["read_only_mount"] is True
    query = {"cluster": "kind-bladerunner", "namespace": AGENTS, "kind": "Pod", "name": name}
    assert _ask(cluster, "engine", RESOLVER_SOCKET, "resolve_target", query) == {
        "result": {"uid": uid}
    }
    gone = {**query, "name": "it-no-such-pod"}
    assert _ask(cluster, "engine", RESOLVER_SOCKET, "resolve_target", gone) == {
        "result": {"uid": None}
    }


def test_the_resolver_socket_is_0660_in_the_pod_group(cluster: Cluster) -> None:
    """The kubelet gives the emptyDir the pod's fsGroup (setgid), so the socket the controller
    binds is in that group, which the engine's uid holds as a supplementary group."""
    seen = _stat(cluster, "controller", RESOLVER_SOCKET)
    assert seen["socket"] is True
    assert seen["mode"] == 0o660
    assert (seen["uid"], seen["gid"]) == (CONTROLLER_UID, FS_GROUP)
    engine = _stat(cluster, "engine", RESOLVER_SOCKET)
    assert engine["me"] == ENGINE_UID
    assert FS_GROUP in engine["groups"]  # type: ignore[operator]
    assert engine["read_only_mount"] is True


def test_another_uid_is_not_answered_on_either_socket(cluster: Cluster) -> None:
    """Every container of the pod holds the fsGroup, so the file mode alone does not tell the
    containers apart: SO_PEERCRED does. The controller's own uid gets no answer on the resolver
    socket, and the engine's gets none on the engine socket; each is dropped unanswered."""
    query = {"cluster": "kind-bladerunner", "namespace": AGENTS, "kind": "Pod", "name": "x"}
    for container, path, op, args in [
        ("controller", RESOLVER_SOCKET, "resolve_target", query),
        ("engine", ENGINE_SOCKET, "status", {}),
    ]:
        answer = _ask(cluster, container, path, op, args)
        # The server closes without reading the request: the client sees the end of the stream
        # or, when its request is still unread, a reset.
        assert answer in ({"dropped": "WireError"}, {"dropped": "ConnectionResetError"}), answer
    status = _ask(cluster, "controller", ENGINE_SOCKET, "status", {})["result"]
    assert status.pop("log_lines_dropped") >= 0
    assert status == {
        "sessions": [],
        "pending_revokes": [],
        "orphans": [],
        "orphans_total": 0,
        "cchia": "on" if cchia_is_on(cluster) else "off",
    }
