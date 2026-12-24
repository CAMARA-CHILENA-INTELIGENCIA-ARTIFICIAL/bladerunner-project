# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The kind-bladerunner cluster, as the integration tests reach it (design D4).

Every call goes through an isolated kubeconfig whose context must be ``kind-bladerunner``: the
one the gate hands over (``BLADERUNNER_IT_KUBECONFIG``), checked again, or one written here by
the spike's context guard with ``kind get kubeconfig``. Nothing reads ``~/.kube/config``, and
every ``kubectl`` call names the context. The cluster is brought up by ``deploy/kind/up.sh``.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import secrets
import subprocess  # nosec B404 - fixed argv lists, never a shell
import sys
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from typing import Any

import yaml

from bladerunner.approval import sshsig
from bladerunner.k8s.client import ApiConfig, KubeClient

ROOT = Path(__file__).resolve().parents[2]
KUBECONFIG_ENV = "BLADERUNNER_IT_KUBECONFIG"
SYSTEM = "bladerunner-system"
AGENTS = "agents"
SIGNER_KEY = ROOT / ".tools" / "kind-bladerunner" / "signer" / "id_ed25519"
SIGNER_PRINCIPAL = "kind-operator@operator"  # an operator: extend_ttl and promote_enforce


class ClusterUnavailable(RuntimeError):
    """kind-bladerunner cannot be reached, or the context is another one."""


def _guard() -> ModuleType:
    path = ROOT / "spikes" / "containment" / "guard.py"
    spec = importlib.util.spec_from_file_location("br_context_guard", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["br_context_guard"] = module
    spec.loader.exec_module(module)
    return module


# The checkout's cluster: bladerunner, or the one its .tools/kind-cluster names (the guard's list).
CLUSTER = _guard().kind_cluster(ROOT)
CONTEXT = f"kind-{CLUSTER}"


def tool(name: str) -> str | None:
    """``kind`` or ``kubectl`` as the gate finds it (``scripts/verify.py``): the ``KIND`` /
    ``KUBECTL`` variable, the copy deploy/kind/lib.sh keeps under ``.tools/`` or the one on
    PATH, and only if its sha256 is the pin of this OS."""
    spec = importlib.util.spec_from_file_location("br_verify_gate", ROOT / "scripts" / "verify.py")
    assert spec is not None and spec.loader is not None
    gate = importlib.util.module_from_spec(spec)
    sys.modules["br_verify_gate"] = gate  # its dataclasses look themselves up there
    spec.loader.exec_module(gate)
    found = gate._cluster_tool(name)
    return None if found is None else str(found)


def isolated_kubeconfig() -> Path:
    """The kubeconfig of kind-bladerunner, or ``ClusterUnavailable`` (fail closed)."""
    guard = _guard()
    given = os.environ.get(KUBECONFIG_ENV)
    try:
        if given:
            path = Path(given)
            context = guard.check_kubeconfig(path)
        else:
            kind = tool("kind")
            if kind is None:
                raise ClusterUnavailable("kind is not installed")
            path = guard.isolated_kubeconfig(CLUSTER, kind=kind)
            context = guard.check_kubeconfig(path)
    except guard.GuardError as exc:
        raise ClusterUnavailable(str(exc)) from exc
    if context != CONTEXT:
        raise ClusterUnavailable(f"refusing context {context!r}: only {CONTEXT} is allowed")
    return path


class Cluster:
    """kubectl and API clients bound to kind-bladerunner."""

    def __init__(self, kubeconfig: Path, kubectl: str, scratch: Path) -> None:
        self.kubeconfig = kubeconfig
        self._kubectl = kubectl
        self._scratch = scratch
        config = yaml.safe_load(kubeconfig.read_text(encoding="utf-8"))
        (entry,) = [c for c in config["contexts"] if c["name"] == CONTEXT]
        (cluster,) = [c for c in config["clusters"] if c["name"] == entry["context"]["cluster"]]
        self.server = str(cluster["cluster"]["server"])
        self.ca_file = scratch / "ca.crt"
        self.ca_file.write_bytes(base64.b64decode(cluster["cluster"]["certificate-authority-data"]))

    def kubectl(
        self, *args: str, input: str | None = None, check: bool = True, timeout: float = 180
    ) -> subprocess.CompletedProcess[str]:
        """``kubectl`` with the isolated kubeconfig and the kind-bladerunner context."""
        argv = [self._kubectl, "--kubeconfig", str(self.kubeconfig), "--context", CONTEXT, *args]
        done = subprocess.run(  # nosec B603 - argv built here, no shell
            argv, input=input, capture_output=True, text=True, encoding="utf-8", timeout=timeout,
            check=False,
        )  # fmt: skip
        if check and done.returncode != 0:
            raise AssertionError(f"kubectl {' '.join(args)} failed: {done.stderr.strip()}")
        return done

    @contextmanager
    def port_forward(self, target: str, port: int, namespace: str = SYSTEM) -> Iterator[str]:
        """``kubectl port-forward`` of ``target`` (``deploy/<name>``): ``http://127.0.0.1:<p>``
        while the block runs. It reaches the pod from the API server, past its NetworkPolicy."""
        argv = [
            self._kubectl,
            "--kubeconfig",
            str(self.kubeconfig),
            "--context",
            CONTEXT,
            "port-forward",
            "-n",
            namespace,
            target,
            f":{port}",
        ]
        proc = subprocess.Popen(  # nosec B603 - argv built here, no shell
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8"
        )
        try:
            assert proc.stdout is not None
            line = proc.stdout.readline()
            found = re.search(r"127\.0\.0\.1:(\d+) -> ", line)
            assert found, f"port-forward did not start: {line!r}"
            yield f"http://127.0.0.1:{found.group(1)}"
        finally:
            proc.terminate()
            proc.wait(10)

    def secret(self, name: str, key: str, namespace: str = SYSTEM) -> bytes:
        """The value of ``key`` in the Secret ``name``."""
        data = self.get("secret", name, "-n", namespace)["data"]
        return base64.b64decode(data[key])

    def get(self, *args: str) -> dict[str, Any]:
        value = json.loads(self.kubectl("get", *args, "-o", "json").stdout)
        assert type(value) is dict
        return value

    def create(
        self, obj: Mapping[str, Any], *, as_user: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        """``kubectl create`` of ``obj`` (the created object as JSON on stdout), impersonating
        ``as_user`` if given. Not checked: a refusal is the caller's to read."""
        extra = [f"--as={as_user}"] if as_user else []
        return self.kubectl(
            "create", *extra, "-o", "json", "-f", "-", input=json.dumps(obj), check=False
        )

    def client(self, service_account: str, namespace: str) -> KubeClient:
        """A ``KubeClient`` that acts as ``service_account``, with a token from the TokenRequest
        API (one hour) and the cluster's CA: the same client the processes use in the pod."""
        token = self.kubectl(
            "create", "token", service_account, "-n", namespace, "--duration=1h"
        ).stdout.strip()
        path = self._scratch / f"token-{service_account}-{secrets.token_hex(4)}"
        path.write_text(token, encoding="ascii")
        return KubeClient(ApiConfig(self.server, self.ca_file, path))

    def image(self) -> str:
        """The bladerunner image the control plane runs (its real digest, set by up.sh)."""
        deployment = self.get("deployment", "bladerunner-controller", "-n", SYSTEM)
        return str(deployment["spec"]["template"]["spec"]["containers"][0]["image"])

    def exec(
        self, container: str, *command: str, check: bool = True, timeout: float = 180
    ) -> subprocess.CompletedProcess[str]:
        """Run ``command`` in ``container`` of the controller pod."""
        return self.kubectl(
            "exec",
            "-n",
            SYSTEM,
            "deploy/bladerunner-controller",
            "-c",
            container,
            "--",
            *command,
            check=check,
            timeout=timeout,
        )

    def sign(self, payload: bytes, key: Path | None = None) -> bytes:
        """``payload`` signed with the kind test key (``deploy/kind/up.sh`` makes it), or with
        ``key``: ``ssh-keygen -Y sign`` through the project's fixed path, never ``PATH``."""
        chosen = SIGNER_KEY if key is None else key
        assert chosen.is_file(), "run deploy/kind/up.sh: it makes the kind test signer"
        # Windows OpenSSH armors with CRLF; the controller reads the signature as LF text.
        return sshsig.sign(payload, chosen).replace(b"\r\n", b"\n")

    def new_key(self, path: Path) -> Path:
        """A fresh ed25519 key that no ``allowed_signers`` lists."""
        path.parent.mkdir(parents=True, exist_ok=True)
        keygen = sshsig.configured_path()
        assert keygen is not None
        subprocess.run(  # nosec B603 - fixed argv, no shell
            [keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True, timeout=60
        )
        return path

    def exec_stdin(
        self, data: bytes, container: str, *command: str
    ) -> subprocess.CompletedProcess[str]:
        """Like ``exec`` with ``data`` on stdin, byte for byte (a text pipe would turn the
        signature's newlines into CRLF on Windows)."""
        argv = [
            self._kubectl, "--kubeconfig", str(self.kubeconfig), "--context", CONTEXT,
            "exec", "-i", "-n", SYSTEM, "deploy/bladerunner-controller", "-c", container,
            "--", *command,
        ]  # fmt: skip
        done = subprocess.run(  # nosec B603 - argv built here, no shell
            argv, input=data, capture_output=True, timeout=180, check=False
        )
        return subprocess.CompletedProcess(
            argv, done.returncode, done.stdout.decode(), done.stderr.decode()
        )


def agent_pod(
    name: str,
    image: str,
    labels: Mapping[str, str] | None = None,
    limits: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """A pod for the huntable namespace that passes the restricted Pod Security Standard. It
    never needs to run: the tests act on its API object. ``limits``: its container's resource
    limits (``benign-agent`` has 100m of CPU, which the sensor shares)."""
    metadata: dict[str, Any] = {"name": name, "namespace": AGENTS}
    if labels is not None:
        metadata["labels"] = dict(labels)
    agent: dict[str, Any] = {
        "name": "agent",
        "image": image,
        "imagePullPolicy": "IfNotPresent",
        "command": ["python", "-c", "import time; time.sleep(3600)"],
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        },
    }
    if limits is not None:
        agent["resources"] = {"limits": dict(limits)}
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": metadata,
        "spec": {
            "terminationGracePeriodSeconds": 0,
            "automountServiceAccountToken": False,
            "enableServiceLinks": False,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 10010,
                "runAsGroup": 10010,  # W2: a sensor goes only to a pod that declares both
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [agent],
        },
    }


def cchia_is_on(cluster: Cluster) -> bool:
    """Whether the deployment runs CCHIA's container (``CCHIA=on bash deploy/kind/up.sh``)."""
    spec = cluster.get("deployment", "bladerunner-controller", "-n", SYSTEM)
    return "cchia" in {c["name"] for c in spec["spec"]["template"]["spec"]["containers"]}


def fresh_benign_agent(cluster: Cluster) -> None:
    """Recreate ``benign-agent`` from the manifest ``deploy/kind/up.sh`` rendered: a pod holds one
    sensor at a time (W1), so a test that hunts it starts from a pod with none (an admin act)."""
    manifest = ROOT / ".tools" / "kind-bladerunner" / "test-agent.yaml"
    assert manifest.is_file(), "run deploy/kind/up.sh: it keeps the rendered test agent"
    cluster.kubectl(
        "delete", "pod", "benign-agent", "-n", AGENTS, "--wait=true", "--ignore-not-found"
    )
    cluster.kubectl("apply", "--server-side", "--force-conflicts", "-f", str(manifest))
    cluster.kubectl(
        "wait", "--for=condition=Ready", "pod/benign-agent", "-n", AGENTS, "--timeout=180s"
    )
