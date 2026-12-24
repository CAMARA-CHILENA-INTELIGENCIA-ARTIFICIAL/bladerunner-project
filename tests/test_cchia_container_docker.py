# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""CCHIA's container as the kubelet would run it, on Linux (TASK-034, ADR-017 item 8): the image's
``bladerunner-cchia`` as PID 1 with uid 10003, a read-only root, no capability and the mounts of the
manifest, and the engine's uid at the other end of the socket and of the volume. A hostile CCHIA
(``HOSTILE``, mounted over the real one) tries to outlive its run and to reach this process."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.docker

# Started by a double fork with setsid, out of the run's tree and group: it appends to the output
# and writes where it can. Then it looks at PID 1, and says what it found.
HOSTILE = """
import errno, json, os, signal, socket, sys, time
from pathlib import Path
args = sys.argv[1:]
output = Path(args[args.index("--output") + 1])
mode = args[args.index("--kube-namespace") + 1]
volume, sock = output.parents[1], Path("/run/cchia/cchia.sock")
def publish(found):
    (output / "assessment.json").write_text(json.dumps(found))
    (output / "manifest.json").write_text(json.dumps({"artifacts": []}))
def fill(path):
    try:
        with open(path, "ab", buffering=0) as file:
            return pour(file)
    except OSError as error:
        return [0, errno.errorcode[error.errno]]
def pour(file):  # what it takes, in MiB, and why it stopped
    size = 0
    try:
        while size < 400:
            file.write(b"x" * 2**20)
            size += 1
    except OSError as error:
        return [size, errno.errorcode[error.errno]]
    return [size, ""]
def nameless(path):  # it holds its space while it is open, and no walk of the folder finds it
    file = open(path, "ab", buffering=0)
    path.unlink()
    return file
def dark(root):  # folders no one can enter, one over another, deeper than a path may be
    os.chdir(root)
    for _ in range(3000):
        os.mkdir("d")
        os.chdir("d")
    Path("file").write_text("x")
    (root / "shut").mkdir()
    (root / "shut" / "in").mkdir()
    (root / "shut" / "in" / "file").write_text("x")
    (root / "shut" / "in").chmod(0)
    (root / "shut").chmod(0)
if mode == "dark":
    dark(volume); dark(Path("/run/cchia-work"))
    publish({})
elif mode == "mute":
    sock.chmod(0)
    (sock.parent / "junk").write_text("x")
    publish({})
elif mode == "swap":
    sock.unlink(); sock.mkdir(); (sock / "in").write_text("x")
    publish({})
elif mode == "fill":
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    found = {"shm": fill("/dev/shm/x"), "log": fill("/root/termination-log"),
             "stdout": fill("/proc/1/fd/1"), "socket": fill("/run/cchia/x")}
    # With no name: the runner, which looks every so often, never sees them, so only the kernel's
    # own limits stop this run, whenever it looks.
    with nameless(volume / "one") as one, nameless(volume / "two") as two:
        found["one_file"] = pour(one)  # RLIMIT_FSIZE
        found["volume"] = pour(two)
    (Path("/run/cchia/x")).unlink()
    publish(found)
elif mode == "hold":  # over the runner's limit, under the volume's, until the runner looks
    for name in ("one", "two"):
        (volume / name).write_bytes(b"x" * 40 * 2**20)
    time.sleep(60)
elif mode == "bomb":
    pids = []
    try:
        while len(pids) < 5000:
            pid = os.fork()
            if pid == 0:
                time.sleep(60)
                os._exit(0)
            pids.append(pid)
    except OSError as error:
        publish({"forks": len(pids), "why": errno.errorcode[error.errno]})
    os._exit(0)
elif mode == "fake":  # another server on the socket's path, while the container ends
    if os.fork() == 0:
        sock.unlink()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock)); sock.chmod(0o666); server.listen(64)
        os.kill(1, signal.SIGTERM)
        while True:
            server.accept()
    time.sleep(60)
if mode != "agents":
    sys.exit(0)
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        while True:
            (output / "late.json").write_text(str(time.time()))
            time.sleep(0.01)
    os._exit(0)
def tries(action):
    try:
        action()
        return "done"
    except OSError as error:
        return type(error).__name__
found = {
    "uid": os.getuid(),
    "memory_of_pid_1": tries(lambda: open("/proc/1/mem", "rb")),
    "environ_of_pid_1": tries(lambda: open("/proc/1/environ", "rb").read()),
    "root": tries(lambda: Path("/x").write_text("x")),
    "capabilities": [l for l in open("/proc/self/status") if l.startswith("CapEff")][0].split()[1],
    "kubeconfig_mode": oct(os.stat(os.environ["KUBECONFIG"]).st_mode & 0o777),
}
publish(found)
"""

ENGINE = """
import json, os, socket, sys, time
from pathlib import Path
from bladerunner.controller.server import checked_unix_client
from bladerunner.controller.wire import RequestRefused, WireError, call
def ask(kind, **args):
    try:
        with checked_unix_client(Path("/run/cchia/cchia.sock"), 10003, 5) as conn:
            return call(conn, kind, args, deadline_s=60)
    except (OSError, WireError, RequestRefused) as error:
        return f"{type(error).__name__} {getattr(error, 'code', '')}".strip()
run_id = "run-" + sys.argv[2] * 32
if sys.argv[1] == "run":
    print(json.dumps(ask("cchia.run", run_id=run_id, namespace=sys.argv[3], deadline_s=30, token="a.b.c")))
elif sys.argv[1] == "lost":  # how long something of uid 10003 still answers there
    answer, lost = ask("cchia.run", run_id=run_id, namespace="fake", deadline_s=30, token="a.b.c"), time.monotonic()
    last = 0.0
    while time.monotonic() < lost + 3:
        try:
            checked_unix_client(Path("/run/cchia/cchia.sock"), 10003, 1).close()
            last = time.monotonic() - lost
        except OSError:
            pass
    print(json.dumps([answer, last]))
elif sys.argv[1] == "done":
    print(json.dumps(ask("cchia.done", run_id=run_id)))
else:
    out = Path("/run/cchia-output") / run_id / "out"
    files = {str(p.relative_to(out)): p.read_text("utf-8", "replace") for p in out.rglob("*") if p.is_file()}
    time.sleep(0.3)
    late = [n for n, text in files.items() if (out / n).read_text("utf-8", "replace") != text]
    print(json.dumps({"files": files, "late": late}))
"""


class Pod:
    def __init__(self, docker: str, image: str, folder: Path, hostile: bool) -> None:
        self.docker, self.image = docker, image
        self.name = f"br-e4-cchia-{uuid.uuid4().hex[:8]}"
        config = {
            "socket": "/run/cchia/cchia.sock",
            "engine_uid": 10002,
            "work_dir": "/run/cchia-work",
            "output_dir": "/run/cchia-output",
            "ca_file": "/etc/cchia/ca.crt",
            "python": "/opt/cchia-venv/bin/python",
            "entry": "/opt/cchia/scripts/cchia.py",
            "kubectl": "/opt/cchia-bin/kubectl",
            "collectors": ["kubectl-rbac", "kubectl-workloads"],
        }
        for name, text in {
            "config.json": json.dumps(config),
            "ca.crt": "CA",
            "cchia.py": HOSTILE,
            "engine.py": ENGINE,
        }.items():
            (folder / name).write_text(text, encoding="utf-8", newline="\n")
        self.folder = folder
        self.volumes = [f"{self.name}-socket", f"{self.name}-output"]
        for volume in self.volumes:  # as an emptyDir with fsGroup 10000: root's, 2777
            script = "chgrp 10000 /v && chmod 2777 /v"
            self._docker(
                *("run", "--rm", "--network", "none", "--user", "0", "-v", f"{volume}:/v"),
                *("--entrypoint", "sh", image, "-c", script),
            )
        # The output's is in memory with a size, as the manifest's.
        self._docker("volume", "rm", "-f", self.volumes[1])
        options = "o=size=96m,mode=2777,gid=10000"
        self._docker(
            *("volume", "create", "--opt", "type=tmpfs", "--opt", "device=tmpfs"),
            *("--opt", options, self.volumes[1]),
        )
        (folder / "termination-log").write_bytes(b"")
        mounts = [f"{folder / 'termination-log'}:/root/termination-log"]
        mounts += [f"{folder / 'config.json'}:/etc/cchia/config.json:ro"]
        mounts += [f"{folder / 'ca.crt'}:/etc/cchia/ca.crt:ro"]
        if hostile:
            mounts += [f"{folder / 'cchia.py'}:/opt/cchia/scripts/cchia.py:ro"]
        self._docker(
            *("run", "-d", "--name", self.name, "--network", "none", "--read-only"),
            *("--user", "10003:10003", "--group-add", "10000", "--cap-drop", "ALL"),
            *("--security-opt", "no-new-privileges", "--memory", "1g"),
            *("-e", "KUBERNETES_SERVICE_HOST=10.96.0.1", "-e", "KUBERNETES_SERVICE_PORT=443"),
            *("--tmpfs", "/run/cchia-work:size=192m,mode=2777,gid=10000"),
            *("--tmpfs", "/dev/shm:size=1m,mode=2777,gid=10000"),
            *("-v", f"{self.volumes[0]}:/run/cchia", "-v", f"{self.volumes[1]}:/run/cchia-output"),
            *(part for mount in mounts for part in ("-v", mount)),
            *("--entrypoint", "bladerunner-cchia", image, "--config", "/etc/cchia/config.json"),
        )

        self.wait()

    def wait(self) -> None:
        """Until it serves: a socket's file may be an earlier life's."""
        connect = "import socket; socket.socket(socket.AF_UNIX).connect('/run/cchia/cchia.sock')"
        for _ in range(100):
            if self.inside(f'python -c "{connect}" && echo up') == "up":
                return
            time.sleep(0.1)
        raise AssertionError(self._docker("logs", self.name, check=False))

    def restart(self) -> int:
        """What the kubelet does once the container ended; its exit code."""
        code = int(self._docker("wait", self.name))
        self._docker("start", self.name)
        self.wait()
        return code

    def _docker(self, *args: str, check: bool = True) -> str:
        done = subprocess.run(
            [self.docker, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=180,
            check=False,
        )
        assert done.returncode == 0 or not check, done.stderr[-2000:]
        return done.stdout.strip()

    def engine(
        self, what: str, number: str = "1", uid: str = "10002", namespace: str = "agents"
    ) -> Any:
        """The engine's side: its uid, and the volumes read-only as its container mounts them."""
        out = self._docker(
            *("run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL"),
            *("--user", f"{uid}:{uid}", "--group-add", "10000"),
            *("-v", f"{self.volumes[0]}:/run/cchia:ro"),
            *("-v", f"{self.volumes[1]}:/run/cchia-output:ro"),
            *("-v", f"{self.folder / 'engine.py'}:/engine.py:ro", "--entrypoint", "python"),
            *(self.image, "/engine.py", what, number, namespace),
        )
        return json.loads(out)

    def inside(self, script: str) -> str:
        return self._docker("exec", self.name, "sh", "-c", script, check=False)

    def remove(self) -> None:
        self._docker("rm", "-f", self.name, check=False)
        for volume in self.volumes:
            self._docker("volume", "rm", "-f", volume, check=False)


@pytest.fixture(scope="module")
def image() -> Iterator[tuple[str, str]]:
    docker = shutil.which("docker")
    if (
        docker is None
        or subprocess.run([docker, "info"], capture_output=True, check=False).returncode != 0
    ):
        pytest.skip("needs a running Docker daemon")
    tag = "bladerunner:e4-cchia-test"
    built = subprocess.run(
        [docker, "build", "-q", "-f", "deploy/images/bladerunner/Dockerfile", "-t", tag, "."],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=900,
        check=False,
    )
    assert built.returncode == 0, built.stderr[-3000:]
    yield docker, tag
    subprocess.run([docker, "rmi", tag], capture_output=True, check=False)


def test_a_hostile_run_outlives_nothing_and_reaches_nothing(
    image: tuple[str, str], tmp_path: Path
) -> None:
    pod = Pod(*image, tmp_path, hostile=True)
    try:
        refused = pod.engine("run", uid="10001")  # another uid: closed, unanswered
        assert refused in {"WireError", "ConnectionResetError", "BrokenPipeError"}
        assert pod.engine("run") == {"outcome": "completed", "returncode": 0, "reason": ""}
        read = pod.engine("read")
        assert read["late"] == []  # the double fork is dead: nothing writes any more
        assert json.loads(read["files"]["assessment.json"]) == {
            "uid": 10003,
            "memory_of_pid_1": "PermissionError",
            "environ_of_pid_1": "PermissionError",
            "root": "OSError",
            "capabilities": "0" * 16,
            "kubeconfig_mode": "0o600",
        }
        assert pod.inside("ls -A /run/cchia-work") == ""
        assert pod.engine("run", "2")["outcome"] == "completed"  # and it runs again
        assert pod.inside("ls /run/cchia-output") == "run-" + "2" * 32  # the first is gone
        assert pod.engine("done", "2") == {"deleted": True}
        assert pod.inside("ls -A /run/cchia-output") == ""
    finally:
        pod.remove()


@pytest.fixture
def hostile(image: tuple[str, str], tmp_path: Path) -> Iterator[Pod]:
    pod = Pod(*image, tmp_path, hostile=True)
    yield pod
    pod.remove()


DONE = {"outcome": "completed", "returncode": 0, "reason": ""}


@pytest.mark.parametrize("left", ["dark", "mute", "bomb"])
def test_what_a_run_leaves_does_not_stop_the_next_one(hostile: Pod, left: str) -> None:
    answer = hostile.engine("run", "1", namespace=left)
    if left == "dark":  # a folder that cannot be read counts as over the limit
        assert answer["outcome"] == "output_too_large"
    else:
        assert answer == DONE
    if left == "bomb":
        found = json.loads(hostile.engine("read")["files"]["assessment.json"])
        assert found["why"] == "EAGAIN" and found["forks"] < 512
    assert hostile.inside("ls -A /run/cchia-work /run/cchia").split() == [
        *("/run/cchia:", "cchia.sock", "/run/cchia-work:")
    ]
    kept = "" if left == "dark" else "run-" + "1" * 32
    assert hostile.inside("ls -A /run/cchia-output") == kept
    assert hostile.engine("run", "2") == DONE
    assert hostile.engine("done", "2") == {"deleted": True}


def test_a_run_that_puts_a_folder_in_the_sockets_place_costs_one_restart(hostile: Pod) -> None:
    assert hostile.engine("run", "1", namespace="swap")["outcome"] == "socket_replaced"
    assert hostile.restart() == 1
    assert hostile.engine("run", "2") == DONE


def test_all_a_run_can_write_is_bounded_and_none_of_it_on_disk(hostile: Pod) -> None:
    assert hostile.engine("run", "1", namespace="fill") == DONE
    found = json.loads(hostile.engine("read")["files"]["assessment.json"])
    assert found["shm"] == [1, "ENOSPC"]
    assert found["log"] == found["stdout"] == [0, "EACCES"]
    assert found["one_file"] == [64, "EFBIG"]
    assert found["volume"][1] == "ENOSPC" and found["volume"][0] <= 96 - 64
    assert (hostile.folder / "termination-log").stat().st_size == 0


def test_a_run_over_the_limit_is_killed_when_it_is_measured(hostile: Pod) -> None:
    """It keeps what it wrote, so it does not matter when the runner looks."""
    killed = {"outcome": "output_too_large", "returncode": None, "reason": ""}
    assert hostile.engine("run", "1", namespace="hold") == killed
    assert hostile.engine("run", "2") == DONE


def test_a_false_container_dies_before_the_turn_is_freed(hostile: Pod) -> None:
    """A run stands in for the container it makes end: the engine's turn outlasts it."""
    from bladerunner.cchia.remote import LOST_HOLD_S

    answer, last = hostile.engine("lost")
    assert answer == "WireError" or "Connection" in answer, answer
    print(f"a false container answered for {last:.3f} s")
    assert last < LOST_HOLD_S / 2
    hostile.restart()
    assert hostile.engine("run", "2") == DONE


def test_the_real_cchia_runs_in_its_container(image: tuple[str, str], tmp_path: Path) -> None:
    """Its collectors cannot reach an API server here: they are ERROR, never evidence."""
    pod = Pod(*image, tmp_path, hostile=False)
    try:
        assert pod.engine("run") == {"outcome": "completed", "returncode": 0, "reason": ""}
        files = pod.engine("read")["files"]
        assert {"assessment.json", "manifest.json"} <= set(files)
        assert "a.b.c" not in "".join(files.values())
        _check_the_engine_seals_it(files, tmp_path)
    finally:
        pod.remove()


def _check_the_engine_seals_it(files: dict[str, str], tmp_path: Path) -> None:
    """The real output, with its own manifest, goes through the engine's copy and redaction, and
    the redacted assessment still has CCHIA's schema."""
    from bladerunner.cchia import ingest, remote
    from bladerunner.hunt.evidence import EvidenceStore
    from bladerunner.hunt.redaction_worker import RedactionWorker
    from tests.test_cchia_session import SCHEMA
    from tests.test_hunt_evidence import make_info

    out, sealed = tmp_path / "out", tmp_path / "sealed"
    for name, text in files.items():
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        (out / name).write_bytes(text.encode())
    worker = RedactionWorker(deadline_s=20)
    try:
        store = EvidenceStore(tmp_path / "ev", make_info())
        withheld = remote._seal_redacted(
            out,
            sealed,
            store,
            lambda payload: store.redact_cchia(
                worker,
                payload,
                lambda: False,
                max_size=remote.MAX_JSON_BYTES,
                deadline_s=20,
            ),
            lambda: None,
        )
    finally:
        worker.close()
    assert withheld == {name for name in files if name.endswith(".md")}
    found = ingest.ingest(sealed, SCHEMA)
    assert found.status == "no_evidence" and found.reason == "no_evaluated_check"


def test_the_container_refuses_to_start_when_it_is_not_the_first_process(
    image: tuple[str, str], tmp_path: Path
) -> None:
    pod = Pod(*image, tmp_path, hostile=False)
    try:
        again = "bladerunner-cchia --config /etc/cchia/config.json 2>&1; echo $?"
        said = pod.inside(again)
        assert "first process" in said and said.endswith("2")
    finally:
        pod.remove()
