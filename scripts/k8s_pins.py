"""Verify third-party Kubernetes pins: manifests by sha256, images by digest.

Usage::

    python scripts/k8s_pins.py spikes/containment/pins.json [--rendered FILE ...]

The lock is JSON: ``{"files": [{"path", "sha256", "url"}], "images": [ref, ...]}``,
with every hash written ``sha256:<hex>`` (a bare hex string reads as a secret to
detect-secrets).
Paths are relative to the lock's directory and may not leave it. ``--rendered``
checks a rendered manifest (``kubectl kustomize`` output): every ``image:`` must
be one of the locked digests. Anything unreadable, empty or unexpected is an
error: the verifier fails closed. Standard library only.

The lock's ``downloads`` section (kind, kubectl and flux release URLs with their
sha256) is not checked here: ``spikes/containment/tools.sh`` (``check_sha``)
verifies each download against it when it is used, and fails closed there.

``kubectl_sha256`` gives the sha256 of the pinned ``kubectl`` of an OS from that section: the
only pin the CCHIA runner accepts for its cluster collectors (``bladerunner.cchia.runner``,
TASK-014 E7b), never one its caller gives. The runner reads it from ``k8s_pins.json``, shipped
with its package and written from the lock by ``--write-cchia-pins`` (final review M-5).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

_IMAGE_REF = re.compile(
    r"^[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?"
    r"@sha256:[0-9a-f]{64}$"
)
_IMAGE_LINE = re.compile(r"^\s*(?:-\s+)?image:\s*['\"]?([^'\"\s#]+)['\"]?\s*(?:#.*)?$")
_SHA256 = re.compile(r"^sha256:[0-9a-f]{64}$")
TOOL_LOCK = Path(__file__).resolve().parents[1] / "spikes" / "containment" / "pins.json"


def kubectl_sha256(tool_os: str | None = None, *, lock: Path = TOOL_LOCK) -> str | None:
    """The hex sha256 of the pinned ``kubectl`` of ``tool_os`` (``linux`` or ``windows``; this
    machine's by default), or None if the lock has no well-formed pin for it."""
    if tool_os is None:
        tool_os = "windows" if sys.platform == "win32" else "linux"
    try:
        downloads = json.loads(lock.read_text(encoding="utf-8"))["downloads"]
        pin = downloads[f"kubectl-{tool_os}-amd64"]["sha256"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if type(pin) is not str or not _SHA256.match(pin):
        return None
    return pin.removeprefix("sha256:")


def cchia_pins(*, lock: Path = TOOL_LOCK) -> dict[str, dict[str, str]]:
    """The content of ``src/bladerunner/cchia/k8s_pins.json``, the kubectl pins the CCHIA runner
    ships with (final review M-5): regenerate it with ``--write-cchia-pins`` when the lock's
    kubectl changes; a test checks they agree."""
    pins = {}
    for tool_os in ("linux", "windows"):
        pin = kubectl_sha256(tool_os, lock=lock)
        if pin is None:
            raise ValueError(f"the lock has no kubectl pin for {tool_os}")
        pins[f"{tool_os}-amd64"] = f"sha256:{pin}"
    return {"kubectl": pins}


CCHIA_PINS = Path(__file__).resolve().parents[1] / "src" / "bladerunner" / "cchia" / "k8s_pins.json"


def image_ref_errors(ref: str) -> list[str]:
    """Return why ``ref`` is not a lowercase, digest-pinned image reference."""
    if not isinstance(ref, str) or not _IMAGE_REF.match(ref):
        return [f"image not pinned by lowercase sha256 digest: {ref!r}"]
    return []


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_lock(lock_path: Path) -> tuple[dict[str, object] | None, list[str]]:
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, [f"cannot read lock {lock_path}: {exc}"]
    if not isinstance(data, dict):
        return None, [f"lock {lock_path} is not an object"]
    return data, []


def verify(lock_path: Path) -> list[str]:
    """Check every pinned file and image reference in the lock."""
    data, errors = _load_lock(lock_path)
    if data is None:
        return errors
    files = data.get("files")
    images = data.get("images")
    if not isinstance(files, list) or not files:
        errors.append("lock has no pinned files")
        files = []
    if not isinstance(images, list) or not images:
        errors.append("lock has no pinned images")
        images = []
    base = lock_path.resolve().parent
    for entry in files:
        if not isinstance(entry, dict):
            errors.append(f"bad file entry: {entry!r}")
            continue
        rel, expected = entry.get("path"), entry.get("sha256")
        if not isinstance(rel, str) or not isinstance(expected, str) or not _SHA256.match(expected):
            errors.append(f"bad file entry: {entry!r}")
            continue
        target = (base / rel).resolve()
        if base not in target.parents:
            errors.append(f"{rel}: path leaves the lock directory")
            continue
        try:
            actual = sha256_file(target)
        except OSError as exc:
            errors.append(f"{rel}: cannot read: {exc}")
            continue
        if f"sha256:{actual}" != expected:
            errors.append(f"{rel}: sha256 {actual} != pinned {expected}")
    for ref in images:
        errors.extend(image_ref_errors(ref))
    return errors


def allowed_images(refs: list[str]) -> set[str]:
    """Locked references plus the same digests without their tag (kustomize drops it)."""
    allowed: set[str] = set()
    for ref in refs:
        allowed.add(ref)
        name, sep, digest = ref.partition("@")
        if not sep:
            continue
        slash = name.rfind("/")
        colon = name.rfind(":")
        if colon > slash:
            name = name[:colon]
        allowed.add(f"{name}@{digest}")
    return allowed


def rendered_errors(text: str, allowed: set[str]) -> list[str]:
    """Every ``image:`` in a rendered manifest must be a locked digest."""
    found = [m.group(1) for line in text.splitlines() if (m := _IMAGE_LINE.match(line))]
    if not found:
        return ["rendered manifest has no images"]
    errors: list[str] = []
    for ref in found:
        errors.extend(image_ref_errors(ref))
        if ref not in allowed:
            errors.append(f"image not in the lock: {ref}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("lock", type=Path)
    parser.add_argument("--rendered", type=Path, action="append", default=[])
    parser.add_argument(
        "--write-cchia-pins", action="store_true", help=f"write {CCHIA_PINS.name} from the lock"
    )
    args = parser.parse_args(argv)
    errors = verify(args.lock)
    if not errors and args.write_cchia_pins:
        content = json.dumps(cchia_pins(lock=args.lock), indent=2, sort_keys=True) + "\n"
        CCHIA_PINS.write_text(content, encoding="utf-8", newline="\n")
    if not errors:
        data, _ = _load_lock(args.lock)
        allowed = allowed_images(list(data["images"])) if data else set()  # type: ignore[call-overload]
        for rendered in args.rendered:
            try:
                text = rendered.read_text(encoding="utf-8")
            except OSError as exc:
                errors.append(f"cannot read {rendered}: {exc}")
                continue
            errors.extend(f"{rendered}: {e}" for e in rendered_errors(text, allowed))
    for error in errors:
        print(f"PIN FAIL: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"pins OK: {args.lock}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
