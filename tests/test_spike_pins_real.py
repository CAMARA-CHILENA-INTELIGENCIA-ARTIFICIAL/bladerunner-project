"""The committed spike pins hold: vendored bytes, and every digest the spike uses is locked."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
SPIKE = ROOT / "spikes" / "containment"
LOCK = SPIKE / "pins.json"
_REF = re.compile(r"[a-z0-9][a-z0-9./_:-]*@sha256:[0-9a-f]{64}")


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("k8s_pins_real", ROOT / "scripts" / "k8s_pins.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["k8s_pins_real"] = module
    spec.loader.exec_module(module)
    return module


p = _load()


def _allowed() -> set[str]:
    images: list[str] = json.loads(LOCK.read_text(encoding="utf-8"))["images"]
    allowed: set[str] = p.allowed_images(images)
    return allowed


def test_committed_lock_matches_the_vendored_files() -> None:
    assert p.verify(LOCK) == []


def test_lock_pins_every_vendored_manifest() -> None:
    pinned = {f["path"] for f in json.loads(LOCK.read_text(encoding="utf-8"))["files"]}
    vendored = {f"cluster/vendor/{f.name}" for f in (SPIKE / "cluster" / "vendor").iterdir()}
    assert vendored and vendored == pinned


def test_kind_node_image_is_locked() -> None:
    refs = [
        m.group(1)
        for line in (SPIKE / "cluster" / "kind.yaml").read_text(encoding="utf-8").splitlines()
        if (m := re.match(r"^\s*image:\s*(\S+)\s*$", line))
    ]
    assert len(refs) == 3
    assert set(refs) <= _allowed(), refs


def test_dockerfile_base_is_locked() -> None:
    dockerfile = ROOT / "deploy" / "images" / "test-agent" / "Dockerfile"
    bases = [
        line.split()[1]
        for line in dockerfile.read_text(encoding="utf-8").splitlines()
        if line.startswith("FROM ")
    ]
    assert bases and set(bases) <= _allowed(), bases


def test_kustomization_digests_are_locked() -> None:
    text = (SPIKE / "cluster" / "kustomization.yaml").read_text(encoding="utf-8")
    pairs = re.findall(r"-\s*name:\s*(\S+)\s*\n\s*digest:\s*(sha256:[0-9a-f]{64})", text)
    names = re.findall(r"^\s*-\s*name:\s*(\S+)\s*$", text, flags=re.MULTILINE)
    assert pairs and len(pairs) == len(names)
    for name, digest in pairs:
        assert f"{name}@{digest}" in _allowed(), name


def test_no_other_digest_in_the_cluster_files_escapes_the_lock() -> None:
    for path in [*(SPIKE / "cluster").glob("*.yaml")]:
        for ref in _REF.findall(path.read_text(encoding="utf-8")):
            assert ref in _allowed(), f"{path.name}: {ref}"
