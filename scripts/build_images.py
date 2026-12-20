"""Build the pod sensor image reproducibly and give its digest to the deployment (TASK-014, E2).

Usage::

    python scripts/build_images.py [--archive FILE] [--write-policy] [--kind-load CLUSTER]
    python scripts/build_images.py --write-config-names
    python scripts/build_images.py --stopper [--archive FILE] [--write-policy] [--kind-load CLUSTER]

It runs ``docker buildx build`` on ``deploy/images/pod-sensor/Dockerfile`` with a fixed
``SOURCE_DATE_EPOCH`` and ``rewrite-timestamp=true`` into an OCI archive, and prints the
manifest digest read from the archive's ``index.json``: two builds of the same sources give the
same digest. ``--write-policy`` writes ``bladerunner-pod-sensor@<digest>`` into the
``sensorImage`` variable of ``deploy/k8s/bladerunner-system/vap-sensor-attach.yaml``, the only
image the admission policy lets a sensor run, and into the controller's ``sensor_image``
(``configmaps.yaml``), the image it attaches. Every immutable ConfigMap of ``configmaps.yaml``
(``CONFIGS``) is named by the hash of its content (``<prefix>-<10 hex>``: the kubelet keeps an
immutable ConfigMap under its name, and ``kubectl apply`` refuses new content under an old one),
so ``--write-policy`` renames them, in ``configmaps.yaml`` and in the Deployments that mount them
(``with_config_names``). ``--write-config-names`` does only that, without building an image, after
a change to a config. ``--kind-load`` loads the archive into a kind
cluster (``kind load image-archive``), which keeps the manifest digest. ``--stopper`` builds the
pod stopper image (``deploy/images/pod-stopper``, TASK-016) the same way and prints its digest;
with ``--write-policy`` it writes ``bladerunner-pod-stopper@<digest>`` into the ``stopperImage``
variable of ``vap-stopper-attach.yaml`` (the only image a suspend container may run, ADR-016 item
6) and into the actuator's ``stopper_image`` (``configmaps.yaml``), the image it attaches, and
renames the ConfigMaps for their content; with ``--kind-load`` it loads it only if that is the
pinned digest.
Standard library only;
anything unexpected fails closed with a non-zero exit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess  # nosec B404 - runs the docker and kind CLIs with fixed arguments
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "deploy" / "images" / "pod-sensor" / "Dockerfile"
SYSTEM = ROOT / "deploy" / "k8s" / "bladerunner-system"
VAP = SYSTEM / "vap-sensor-attach.yaml"
# The controller's config names the same image: the sensor it attaches at a session's open.
CONFIG = SYSTEM / "configmaps.yaml"
CONTROLLER = SYSTEM / "controller.yaml"
CONFIG_PREFIX = "bladerunner-controller-config"
# Each immutable ConfigMap of configmaps.yaml and the manifests (in SYSTEM) that mount it.
CONFIGS = {
    "bladerunner-signer": ("controller.yaml",),
    CONFIG_PREFIX: ("controller.yaml",),
    "bladerunner-engine-config": ("controller.yaml",),
    "bladerunner-cchia-config": ("cchia/controller.yaml",),
    "bladerunner-granter-config": ("granter.yaml",),
    "bladerunner-actuator-config": ("actuator.yaml",),
}
IMAGE = "bladerunner-pod-sensor"
TAG = f"{IMAGE}:build"
STOPPER_DOCKERFILE = ROOT / "deploy" / "images" / "pod-stopper" / "Dockerfile"
STOPPER_IMAGE = "bladerunner-pod-stopper"
STOPPER_TAG = f"{STOPPER_IMAGE}:build"
STOPPER_VAP = SYSTEM / "vap-stopper-attach.yaml"
SOURCE_DATE_EPOCH = "1765411200"  # 2025-12-11T00:00:00Z, fixed so that builds are reproducible
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def _policy_line(image: str) -> re.Pattern[str]:
    return re.compile(
        r"^(?P<head>\s*expression: \"')"
        + re.escape(image)
        + r"@(?P<digest>sha256:[0-9a-f]{64})(?P<tail>'\"\s*)$"
    )


def _tool(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        raise RuntimeError(f"{name} is not on PATH")
    return path


def digest_of(archive: Path) -> str:
    """The manifest digest of a single-image OCI archive."""
    with tarfile.open(archive) as tar:
        handle = tar.extractfile("index.json")
        if handle is None:
            raise ValueError("the archive has no index.json")
        manifests = json.load(handle).get("manifests")
    if not isinstance(manifests, list) or len(manifests) != 1:
        raise ValueError("the archive must hold exactly one manifest")
    digest = manifests[0].get("digest")
    if not isinstance(digest, str) or not _DIGEST.match(digest):
        raise ValueError(f"bad manifest digest: {digest!r}")
    return digest


def build(archive: Path, dockerfile: Path = DOCKERFILE, tag: str = TAG) -> str:
    """Build an image (the sensor's by default) into ``archive`` (OCI) and return its manifest
    digest."""
    env = dict(os.environ, SOURCE_DATE_EPOCH=SOURCE_DATE_EPOCH)
    command = [
        _tool("docker"), "buildx", "build", "--provenance=false", "--sbom=false",
        "--platform", "linux/amd64", "-f", str(dockerfile), "-t", tag,
        "--output", f"type=oci,dest={archive},rewrite-timestamp=true", str(ROOT),
    ]  # fmt: skip
    subprocess.run(command, check=True, env=env, capture_output=True)  # nosec B603 - fixed docker or kind arguments, no shell
    return digest_of(archive)


def policy_image(text: str, image: str = IMAGE) -> str:
    """The ``image`` (the sensor's by default) named by the admission policy text."""
    pattern = _policy_line(image)
    for line in text.splitlines():
        match = pattern.match(line)
        if match:
            return f"{image}@{match['digest']}"
    raise ValueError(f"the policy names no {image} image")


def with_policy_image(text: str, digest: str, image: str = IMAGE) -> str:
    """``text`` with the policy's ``image`` (the sensor's by default) set to ``image@digest``."""
    if not _DIGEST.match(digest):
        raise ValueError(f"bad digest: {digest!r}")
    policy_image(text, image)
    pattern = _policy_line(image)
    out = []
    for line in text.splitlines(keepends=True):
        match = pattern.match(line.rstrip("\r\n"))
        if match:
            ending = line[len(line.rstrip("\r\n")) :]
            line = f"{match['head']}{image}@{digest}{match['tail']}{ending}"
        out.append(line)
    return "".join(out)


_CONFIG_LINE = re.compile(
    r'^(?P<head>\s*"sensor_image": ")' + re.escape(IMAGE) + r'@sha256:[0-9a-f]{64}(?P<tail>".*)$'
)


def with_config_image(text: str, digest: str) -> str:
    """``text`` (the ConfigMaps) with the controller's ``sensor_image`` set to ``IMAGE@digest``."""
    if not _DIGEST.match(digest):
        raise ValueError(f"bad digest: {digest!r}")
    out, found = [], False
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        match = _CONFIG_LINE.match(body)
        if match:
            found = True
            line = f"{match['head']}{IMAGE}@{digest}{match['tail']}{line[len(body) :]}"
        out.append(line)
    if not found:
        raise ValueError("the config names no sensor image")
    return "".join(out)


_STOPPER_CONFIG_LINE = re.compile(
    r'^(?P<head>\s*"stopper_image": ")'
    + re.escape(STOPPER_IMAGE)
    + r'@sha256:[0-9a-f]{64}(?P<tail>".*)$'
)


def with_actuator_stopper_image(text: str, digest: str) -> str:
    """``text`` (the ConfigMaps) with the actuator's ``stopper_image`` set to
    ``STOPPER_IMAGE@digest``."""
    if not _DIGEST.match(digest):
        raise ValueError(f"bad digest: {digest!r}")
    out, found = [], False
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        match = _STOPPER_CONFIG_LINE.match(body)
        if match:
            found = True
            line = f"{match['head']}{STOPPER_IMAGE}@{digest}{match['tail']}{line[len(body) :]}"
        out.append(line)
    if not found:
        raise ValueError("the config names no stopper image")
    return "".join(out)


def config_name_pattern(prefix: str) -> re.Pattern[str]:
    """A name of the ConfigMap ``prefix``: the prefix alone or with one suffix (``-<10 hex>``, or
    an older ``-v2``), as a whole word."""
    return re.compile(r"(?<![-0-9a-z])" + re.escape(prefix) + r"(?:-[0-9a-z]+)?(?![-0-9a-z])")


def _config_document(text: str, prefix: str) -> str:
    """The YAML document of the ConfigMap ``prefix`` in ``configmaps.yaml``."""
    name = config_name_pattern(prefix).pattern
    found = [
        doc
        for doc in re.split(r"^---\s*$", text, flags=re.MULTILINE)
        if re.search(r"^\s*name: " + name + r"\s*$", doc, flags=re.MULTILINE)
    ]
    if len(found) != 1:
        raise ValueError(f"the ConfigMap {prefix} is not found once")
    return found[0]


def config_name(text: str, prefix: str = CONFIG_PREFIX) -> str:
    """The name of the ConfigMap ``prefix`` for its content: the prefix and the first 10 hex of
    the SHA-256 of its ``config.json``, canonical (sorted keys, no spaces)."""
    lines = _config_document(text, prefix).splitlines()
    start = next((i for i, line in enumerate(lines) if line.strip() == "config.json: |"), None)
    if start is None:
        raise ValueError(f"the ConfigMap {prefix} has no config.json")
    indent = len(lines[start]) - len(lines[start].lstrip())
    body = []
    for line in lines[start + 1 :]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    canonical = json.dumps(json.loads("\n".join(body)), sort_keys=True, separators=(",", ":"))
    return f"{prefix}-{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:10]}"


def with_config_name(configmaps: str, controller: str) -> tuple[str, str]:
    """Both manifests with the controller's ConfigMap named for its content (``config_name``)."""
    texts = with_config_names(configmaps, {"controller.yaml": controller}, [CONFIG_PREFIX])
    return texts["configmaps.yaml"], texts["controller.yaml"]


def with_config_names(
    configmaps: str, mounts: dict[str, str], prefixes: list[str] | None = None
) -> dict[str, str]:
    """``configmaps.yaml`` and the manifests that mount its ConfigMaps (by file name), each
    ConfigMap of ``prefixes`` (all of ``CONFIGS`` by default) named for its content."""
    texts = {"configmaps.yaml": configmaps, **mounts}
    for prefix in CONFIGS if prefixes is None else prefixes:
        name = config_name(configmaps, prefix)
        pattern = config_name_pattern(prefix)
        for mount in CONFIGS[prefix]:
            if not pattern.search(texts[mount]):
                raise ValueError(f"{mount} names no {prefix}")
            texts[mount] = pattern.sub(name, texts[mount])
        texts["configmaps.yaml"] = pattern.sub(name, texts["configmaps.yaml"])
    return texts


def write_config_names(system: Path, changed: dict[str, str] | None = None) -> None:
    """Rename the immutable ConfigMaps of ``system`` for their content, in place. ``changed``
    holds new texts of files of ``system`` (by name): every text is computed before any file is
    written, so a failure leaves the folder as it was."""
    names = ["configmaps.yaml", *sorted({m for mounts in CONFIGS.values() for m in mounts})]
    on_disk = {
        name: (system / name).read_bytes().decode("utf-8") for name in {*names, *(changed or {})}
    }
    texts = {**on_disk, **(changed or {})}
    written = {
        **texts,
        **with_config_names(texts["configmaps.yaml"], {n: texts[n] for n in names[1:]}),
    }
    for name, text in written.items():
        if text != on_disk[name]:
            (system / name).write_text(text, encoding="utf-8", newline="")


def require_pinned(digest: str, policy_text: str, image: str = IMAGE) -> None:
    """``ValueError`` unless ``digest`` is the ``image`` digest the admission policy pins."""
    pinned = policy_image(policy_text, image)
    if pinned != f"{image}@{digest}":
        raise ValueError(f"built {image}@{digest} is not the pinned {pinned}")


def _image_id(node: str, ref: str) -> str:
    command = [_tool("docker"), "exec", node, "crictl", "inspecti", "-o", "json", ref]
    answer = subprocess.run(command, check=True, capture_output=True, text=True)  # nosec B603 - fixed docker arguments, no shell
    image_id = json.loads(answer.stdout)["status"]["id"]
    if not isinstance(image_id, str) or not image_id:
        raise RuntimeError(f"no image id for {ref} on {node}")
    return image_id


def kind_load(
    archive: Path, cluster: str, digest: str, *, image: str = IMAGE, tag: str = TAG
) -> None:
    """Load the archive into each node of a kind cluster and name it by digest there.

    ``kind load image-archive`` keeps the manifest but records it under an ``import-<date>``
    name, so the kubelet does not find ``IMAGE@digest`` with ``imagePullPolicy: Never``; each
    node's containerd gets the digested name with ``ctr images tag``.
    """
    if not _DIGEST.match(digest):
        raise ValueError(f"bad digest: {digest!r}")
    kind = os.environ.get("KIND") or _tool("kind")  # deploy/kind/lib.sh exports the pinned kind
    run = [kind, "load", "image-archive", str(archive), "--name", cluster]
    subprocess.run(run, check=True, capture_output=True)  # nosec B603 - fixed docker or kind arguments, no shell
    listed = [kind, "get", "nodes", "--name", cluster]
    nodes = subprocess.run(listed, check=True, capture_output=True, text=True).stdout.split()  # nosec B603 - fixed docker or kind arguments, no shell
    if not nodes:
        raise RuntimeError(f"kind cluster {cluster} has no nodes")
    for node in nodes:
        named = f"docker.io/library/{image}@{digest}"
        listing = [_tool("docker"), "exec", node, "ctr", "-n", "k8s.io", "images", "ls", "-q"]
        held = subprocess.run(listing, check=True, capture_output=True, text=True).stdout  # nosec B603 - fixed docker or kind arguments, no shell
        if named not in held.split():  # never --force: a name already there stays as it is
            retag = [
                _tool("docker"), "exec", node, "ctr", "-n", "k8s.io", "images", "tag",
                f"docker.io/library/{tag}", named,
            ]  # fmt: skip
            subprocess.run(retag, check=True, capture_output=True)  # nosec B603 - fixed docker arguments, no shell
        if _image_id(node, named) != _image_id(node, f"docker.io/library/{tag}"):
            raise RuntimeError(f"{named} on {node} is not the same image as {tag}")


def _build_stopper(archive: Path | None, write_policy: bool, cluster: str | None) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        target = archive or Path(tmp) / "pod-stopper.tar"
        try:
            digest = build(target, STOPPER_DOCKERFILE, STOPPER_TAG)
            if write_policy:
                text = STOPPER_VAP.read_bytes().decode("utf-8")
                written = with_policy_image(text, digest, STOPPER_IMAGE)
                config = with_actuator_stopper_image(CONFIG.read_bytes().decode("utf-8"), digest)
                write_config_names(SYSTEM, {STOPPER_VAP.name: written, CONFIG.name: config})
            if cluster:
                text = STOPPER_VAP.read_bytes().decode("utf-8")
                require_pinned(digest, text, STOPPER_IMAGE)
                kind_load(target, cluster, digest, image=STOPPER_IMAGE, tag=STOPPER_TAG)
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.CalledProcessError) as exc:
            print(f"build_images: {exc}", file=sys.stderr)
            return 1
    print(f"{STOPPER_IMAGE}@{digest}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--archive", type=Path, default=None)
    parser.add_argument("--write-policy", action="store_true")
    parser.add_argument("--kind-load", metavar="CLUSTER", default=None)
    parser.add_argument("--write-config-names", action="store_true")
    parser.add_argument("--stopper", action="store_true")
    args = parser.parse_args(argv)
    if args.stopper:
        if args.write_config_names:
            print("build_images: --stopper writes no config names", file=sys.stderr)
            return 2
        return _build_stopper(args.archive, args.write_policy, args.kind_load)
    if args.write_config_names:
        if args.write_policy or args.kind_load or args.archive:
            print(
                "build_images: --write-config-names builds nothing; use it alone", file=sys.stderr
            )
            return 2
        try:
            write_config_names(SYSTEM)
        except (OSError, ValueError) as exc:
            print(f"build_images: {exc}", file=sys.stderr)
            return 1
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        archive = args.archive or Path(tmp) / "pod-sensor.tar"
        try:
            digest = build(archive)
            if args.write_policy:
                policy = with_policy_image(VAP.read_bytes().decode("utf-8"), digest)
                config = with_config_image(CONFIG.read_bytes().decode("utf-8"), digest)
                write_config_names(SYSTEM, {VAP.name: policy, CONFIG.name: config})
            if args.kind_load:
                require_pinned(digest, VAP.read_bytes().decode("utf-8"))
                kind_load(archive, args.kind_load, digest)
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.CalledProcessError) as exc:
            print(f"build_images: {exc}", file=sys.stderr)
            return 1
    print(f"{IMAGE}@{digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
