"""``scripts/k8s_pins.py`` fails closed on any third-party pin that drifts."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "k8s_pins.py"
_DIGEST = "sha256:" + "a" * 64


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("k8s_pins", _SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["k8s_pins"] = module
    spec.loader.exec_module(module)
    return module


p = _load()


def _lock(tmp_path: Path, content: bytes = b"kind: List\n", **extra: object) -> Path:
    (tmp_path / "vendor.yaml").write_bytes(content)
    lock = {
        "files": [
            {
                "path": "vendor.yaml",
                "sha256": "sha256:" + hashlib.sha256(b"kind: List\n").hexdigest(),
                "url": "https://example.invalid/vendor.yaml",
            }
        ],
        "images": [f"quay.io/calico/node@{_DIGEST}"],
    }
    lock.update(extra)
    path = tmp_path / "pins.json"
    path.write_text(json.dumps(lock), encoding="utf-8")
    return path


def test_digest_pinned_image_is_accepted() -> None:
    assert p.image_ref_errors(f"quay.io/calico/node@{_DIGEST}") == []
    assert p.image_ref_errors(f"quay.io/calico/node:v3.33.1@{_DIGEST}") == []


def test_tag_only_short_or_uppercase_image_is_rejected() -> None:
    assert p.image_ref_errors("quay.io/calico/node:v3.33.1")
    assert p.image_ref_errors("quay.io/calico/node@sha256:abc")
    assert p.image_ref_errors(f"Quay.io/calico/node@{_DIGEST}")
    assert p.image_ref_errors("quay.io/calico/node@sha256:" + "A" * 64)
    assert p.image_ref_errors("")


def test_verify_passes_on_the_pinned_bytes(tmp_path: Path) -> None:
    assert p.verify(_lock(tmp_path)) == []


def test_one_changed_byte_fails(tmp_path: Path) -> None:
    errors = p.verify(_lock(tmp_path, content=b"kind: Lisu\n"))
    assert any("vendor.yaml" in e for e in errors)


def test_missing_vendor_file_fails(tmp_path: Path) -> None:
    lock = _lock(tmp_path)
    (tmp_path / "vendor.yaml").unlink()
    assert p.verify(lock)


def test_image_by_tag_in_the_lock_fails(tmp_path: Path) -> None:
    errors = p.verify(_lock(tmp_path, images=["quay.io/calico/node:v3.33.1"]))
    assert any("quay.io/calico/node:v3.33.1" in e for e in errors)


def test_empty_or_unreadable_lock_fails_closed(tmp_path: Path) -> None:
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"files": [], "images": []}), encoding="utf-8")
    assert p.verify(empty)
    broken = tmp_path / "broken.json"
    broken.write_text("{", encoding="utf-8")
    assert p.verify(broken)
    assert p.verify(tmp_path / "absent.json")


def test_lock_path_may_not_escape_its_directory(tmp_path: Path) -> None:
    lock = _lock(tmp_path)
    data = json.loads(lock.read_text(encoding="utf-8"))
    data["files"][0]["path"] = "../vendor.yaml"
    lock.write_text(json.dumps(data), encoding="utf-8")
    assert p.verify(lock)


def test_rendered_manifest_must_use_only_locked_digests() -> None:
    allowed = {f"quay.io/calico/node@{_DIGEST}"}
    good = f"spec:\n  containers:\n  - image: quay.io/calico/node@{_DIGEST}\n"
    assert p.rendered_errors(good, allowed) == []
    by_tag = "      image: quay.io/calico/node:v3.33.1\n"
    assert p.rendered_errors(by_tag, allowed)
    other = "      - image: 'quay.io/calico/cni@sha256:" + "b" * 64 + "'\n"
    assert p.rendered_errors(other, allowed)
    assert p.rendered_errors("kind: List\n", allowed)


def test_main_exit_codes(tmp_path: Path) -> None:
    assert p.main([str(_lock(tmp_path))]) == 0
    assert p.main([str(_lock(tmp_path, content=b"x"))]) == 1


def test_allowed_images_accept_the_digest_without_the_tag() -> None:
    allowed = p.allowed_images([f"quay.io/calico/node:v3.33.1@{_DIGEST}"])
    assert f"quay.io/calico/node@{_DIGEST}" in allowed
    assert f"quay.io/calico/node:v3.33.1@{_DIGEST}" in allowed
    assert p.rendered_errors(f"  image: quay.io/calico/node@{_DIGEST}\n", allowed) == []
    assert p.allowed_images([f"localhost:5000/x:1@{_DIGEST}"]) >= {f"localhost:5000/x@{_DIGEST}"}


def test_file_pin_without_the_sha256_prefix_fails(tmp_path: Path) -> None:
    lock = _lock(tmp_path)
    data = json.loads(lock.read_text(encoding="utf-8"))
    data["files"][0]["sha256"] = data["files"][0]["sha256"].removeprefix("sha256:")
    lock.write_text(json.dumps(data), encoding="utf-8")
    assert p.verify(lock)


# --- TASK-014 E7b: the kubectl of CCHIA's collectors is pinned here ---------------------------------


def test_the_kubectl_pin_of_each_os_is_the_tool_locks() -> None:
    lock = json.loads((_SCRIPT.parents[1] / "spikes" / "containment" / "pins.json").read_text())
    for tool_os in ("linux", "windows"):
        pinned = lock["downloads"][f"kubectl-{tool_os}-amd64"]["sha256"].removeprefix("sha256:")
        assert p.kubectl_sha256(tool_os) == pinned
    assert p.kubectl_sha256() == p.kubectl_sha256("windows" if sys.platform == "win32" else "linux")
    assert p.kubectl_sha256("plan9") is None


def test_a_kubectl_pin_that_is_missing_or_malformed_is_none(tmp_path: Path) -> None:
    for body in ("{", "[]", '{"downloads": {}}', '{"downloads": {"kubectl-linux-amd64": {}}}'):
        (tmp_path / "pins.json").write_text(body, encoding="utf-8")
        assert p.kubectl_sha256("linux", lock=tmp_path / "pins.json") is None
    bad = {"downloads": {"kubectl-linux-amd64": {"sha256": "sha256:ABC"}}}
    (tmp_path / "pins.json").write_text(json.dumps(bad), encoding="utf-8")
    assert p.kubectl_sha256("linux", lock=tmp_path / "pins.json") is None
    assert p.kubectl_sha256("linux", lock=tmp_path / "absent.json") is None
