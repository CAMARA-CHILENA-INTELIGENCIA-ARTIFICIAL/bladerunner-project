# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The engine's evidence quota (final review SR I3, CR M5).

A compromised controller must not be able to fill the evidence ``emptyDir`` until the kubelet
evicts the controller pod, which would wipe every session's evidence and the nonce store. So the
engine keeps one byte quota over every session, open and closed, below the volume's size with
headroom for what is always written (transitions, seals, nonces); it refuses with a fixed code,
never crashes; it bounds each event from the controller to the normalizer's 256 KiB; and it caps
the checkpoints the unsigned relayed commands write."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from bladerunner.controller.wire import RequestRefused
from bladerunner.engine import sessions as engine_sessions
from bladerunner.hunt.events.normalizer import Limits
from tests.operator_rig import OperatorRig

ROOT = Path(__file__).resolve().parents[1]
KIB = 1024
MIB = 1024 * KIB


def _rig(tmp_path: Path, **options: Any) -> OperatorRig:
    return OperatorRig(tmp_path, **options)


@pytest.fixture
def rigs() -> Iterator[list[OperatorRig]]:
    made: list[OperatorRig] = []
    yield made
    for rig in made:
        rig.close()


def _refused(rig: OperatorRig, op: str, /, **args: object) -> str:
    with pytest.raises(RequestRefused) as caught:
        rig.call(op, **args)
    return caught.value.code


def _event(size: int) -> dict[str, object]:
    """An event of the controller's shape whose compact JSON is about ``size`` bytes."""
    event: dict[str, object] = {
        "v": 1,
        "source": "netflow",
        "type": "observation",
        "fields": {"blob": ""},
        "signals": [],
        "limits_hit": [],
    }
    event["fields"] = {"blob": "a" * (size - len(json.dumps(event, separators=(",", ":"))))}
    return event


def _record(rig: OperatorRig, session_id: str, event: dict[str, object]) -> object:
    return rig.call(
        "session.record", session_id=session_id, source="netflow", type="observation", event=event
    )


def _on_disk(root: Path) -> int:
    """Bytes in blocks of 4 KiB, as the kubelet counts an emptyDir, files and folders."""
    total = 0
    for folder, folders, files in os.walk(root):
        total += 4096 * len(folders)
        for name in files:
            total += -(-os.path.getsize(Path(folder) / name) // 4096) * 4096
    return total


def _evidence_volume() -> int:
    docs = list(
        yaml.safe_load_all(
            (ROOT / "deploy/k8s/bladerunner-system/controller.yaml").read_text("utf-8")
        )
    )
    volumes = next(d for d in docs if d and d.get("kind") == "Deployment")["spec"]["template"][
        "spec"
    ]["volumes"]
    limit = next(v for v in volumes if v["name"] == "evidence")["emptyDir"]["sizeLimit"]
    assert limit.endswith("Gi") or limit.endswith("Mi")
    return int(limit[:-2]) * (1024 * MIB if limit.endswith("Gi") else MIB)


def test_the_quota_stays_below_the_evidence_volume_with_headroom() -> None:
    quota = engine_sessions.EVIDENCE_QUOTA_BYTES
    volume = _evidence_volume()
    assert engine_sessions.EVIDENCE_VOLUME_BYTES == volume
    assert quota + engine_sessions.EVIDENCE_HEADROOM_BYTES == volume
    assert engine_sessions.EVIDENCE_HEADROOM_BYTES >= 128 * MIB


def test_an_event_over_the_normalizers_limit_is_refused(
    tmp_path: Path, rigs: list[OperatorRig]
) -> None:
    rig = _rig(tmp_path)
    rigs.append(rig)
    session_id = rig.start("observe")
    events = rig.root / session_id / "events"
    before = len(list(events.iterdir()))
    assert (
        _refused(
            rig,
            "session.record",
            session_id=session_id,
            source="netflow",
            type="observation",
            event=_event(Limits().event + 1),
        )
        == "event_too_large"
    )
    assert len(list(events.iterdir())) == before
    assert "citation" in _record(rig, session_id, _event(Limits().event - 64))  # type: ignore[operator]


def test_the_quota_is_shared_by_every_session_and_refused_with_a_fixed_code(
    tmp_path: Path, rigs: list[OperatorRig]
) -> None:
    quota = 600 * KIB
    rig = _rig(tmp_path, evidence_quota=quota)
    rigs.append(rig)
    first, second = rig.start("observe"), rig.start("observe")
    refused_at = None
    for n in range(100):
        try:
            _record(rig, (first, second)[n % 2], _event(40 * KIB))
        except RequestRefused as refused:
            assert refused.code == "evidence_quota"
            refused_at = n
            break
    assert refused_at is not None and refused_at > 2
    assert _on_disk(rig.root) <= quota + 64 * KIB  # what is always written: transitions
    assert _refused(rig, "session.open", **_open_args(rig)) == "evidence_quota"
    # what ends a session is never refused
    assert rig.call("session.abort", session_id=first, actor="bob") == {"state": "closed"}
    assert rig.call("session.close", session_id=second, actor="bob")["state"] == "closed"


def _open_args(rig: OperatorRig) -> dict[str, object]:
    return {
        "namespace": "agents",
        "kind": "Pod",
        "name": "suspect-0",
        "ttl_s": 1800,
        "mode": "observe",
        "policy": None,
        "actor": "alice",
    }


def test_the_quota_counts_what_is_on_disk_when_the_engine_starts(
    tmp_path: Path, rigs: list[OperatorRig]
) -> None:
    """A restart of the engine container keeps the emptyDir: what is there is counted."""
    root = tmp_path / "evidence"
    (root / "hs-0000000000000000").mkdir(parents=True)
    (root / "hs-0000000000000000" / "big").write_bytes(b"x" * 300 * KIB)
    rig = _rig(tmp_path, evidence_quota=256 * KIB)
    rigs.append(rig)
    assert _refused(rig, "session.open", **_open_args(rig)) == "evidence_quota"


def test_the_checkpoints_of_the_unsigned_relayed_commands_are_capped_per_session(
    tmp_path: Path, rigs: list[OperatorRig]
) -> None:
    cap = engine_sessions.MAX_RELAYED_CHECKPOINTS
    assert 0 < cap <= 256
    rig = _rig(tmp_path)
    rigs.append(rig)
    session_id = rig.start("observe")
    ask = {"session_id": session_id, "actor": "carol", "extra_s": 600}
    for _ in range(cap):
        assert "request" in rig.call("session.extension_request", **ask)
    assert _refused(rig, "session.extension_request", **ask) == "checkpoint_limit"
    other = rig.start("observe")  # per session
    assert "request" in rig.call("session.extension_request", **{**ask, "session_id": other})


def test_a_checkpoint_is_refused_once_the_quota_is_spent(
    tmp_path: Path, rigs: list[OperatorRig]
) -> None:
    rig = _rig(tmp_path, evidence_quota=300 * KIB)
    rigs.append(rig)
    session_id = rig.start("observe")
    for size in (40 * KIB, 1 * KIB):  # fill it to the last few blocks
        with pytest.raises(RequestRefused):
            for _ in range(200):
                _record(rig, session_id, _event(size))
    ask = {"session_id": session_id, "actor": "carol", "extra_s": 600}
    assert _refused(rig, "session.extension_request", **ask) == "evidence_quota"
