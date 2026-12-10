# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""CCHIA's output under cchia/before and cchia/after is part of the sealed evidence."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from bladerunner.hunt import evidence
from bladerunner.hunt.evidence import EvidenceStore, verify_evidence
from bladerunner.hunt.session import EvidenceError
from tests.test_hunt_evidence import ID, open_store


def run_fake_cchia(store: EvidenceStore, phase: str) -> Path:
    """What CCHIA leaves in its --output: files at two depths."""
    output = store.cchia_output(phase)
    output.mkdir()
    (output / "assessment.json").write_text('{"a": 1}', encoding="utf-8")
    (output / "manifest.json").write_text('{"m": 1}', encoding="utf-8")
    (output / "evidence" / "CCHIA-K8S-001").mkdir(parents=True)
    (output / "evidence" / "CCHIA-K8S-001" / "e.json").write_text("{}", encoding="utf-8")
    store.add_cchia(phase)
    return output


def sealed(tmp_path: Path, phases: tuple[str, ...] = ("before", "after")) -> tuple[Path, str]:
    store = open_store(tmp_path, events=2)
    for phase in phases:
        run_fake_cchia(store, phase)
    return tmp_path / ID, store.seal()


def test_cchia_output_is_sealed_and_verifies_intact(tmp_path: Path) -> None:
    path, digest = sealed(tmp_path)
    assert verify_evidence(path, expected_manifest_sha256=digest) == []
    files = json.loads((path / "manifest.json").read_text(encoding="utf-8"))["files"]
    assert "cchia/after/assessment.json" in files
    assert "cchia/before/evidence/CCHIA-K8S-001/e.json" in files


def test_one_byte_changed_in_the_after_assessment_is_tampered(tmp_path: Path) -> None:
    path, digest = sealed(tmp_path)
    target = path / "cchia" / "after" / "assessment.json"
    target.write_bytes(target.read_bytes().replace(b"1", b"2"))
    problems = verify_evidence(path, expected_manifest_sha256=digest)
    assert any("manifest.json: damaged" in p for p in problems)


@pytest.mark.parametrize(
    "extra", ["stray.json", "cchia/notes.txt", "cchia/during/x.json", "events/x.txt"]
)
def test_a_file_outside_cchia_before_or_after_is_unexpected(tmp_path: Path, extra: str) -> None:
    path, digest = sealed(tmp_path)
    (path / extra).parent.mkdir(parents=True, exist_ok=True)
    (path / extra).write_text("x", encoding="utf-8")
    problems = verify_evidence(path, expected_manifest_sha256=digest)
    assert any("unexpected" in p for p in problems)


def test_a_file_added_or_removed_under_cchia_after_sealing_is_tampered(tmp_path: Path) -> None:
    path, digest = sealed(tmp_path)
    (path / "cchia" / "after" / "late.json").write_text("{}", encoding="utf-8")
    assert verify_evidence(path, expected_manifest_sha256=digest)
    (path / "cchia" / "after" / "late.json").unlink()
    (path / "cchia" / "before" / "manifest.json").unlink()
    assert verify_evidence(path, expected_manifest_sha256=digest)


def test_evidence_without_cchia_stays_intact_and_unchanged(tmp_path: Path) -> None:
    store = open_store(tmp_path, events=2)
    digest = store.seal()
    path = tmp_path / ID
    assert verify_evidence(path, expected_manifest_sha256=digest) == []
    files = json.loads((path / "manifest.json").read_text(encoding="utf-8"))["files"]
    assert sorted(files) == ["events/000001.json", "events/000002.json", "session.json"]


def test_a_run_that_wrote_nothing_still_verifies(tmp_path: Path) -> None:
    store = open_store(tmp_path, events=1)
    store.cchia_output("before").mkdir()
    store.add_cchia("before")
    assert verify_evidence(tmp_path / ID, expected_manifest_sha256=store.seal()) == []


def test_only_before_and_after_are_phases(tmp_path: Path) -> None:
    store = open_store(tmp_path)
    with pytest.raises(ValueError):
        store.cchia_output("during")
    with pytest.raises(ValueError):
        store.add_cchia("../events")


def test_the_output_is_new_each_time(tmp_path: Path) -> None:
    store = open_store(tmp_path)
    output = store.cchia_output("before")
    assert output == tmp_path / ID / "cchia" / "before"
    assert not output.exists()


def test_nothing_is_added_after_the_seal(tmp_path: Path) -> None:
    store = open_store(tmp_path)
    store.seal()
    with pytest.raises(EvidenceError):
        store.cchia_output("after")
    with pytest.raises(EvidenceError):
        store.add_cchia("after")


def test_a_link_in_the_cchia_output_is_refused(tmp_path: Path) -> None:
    store = open_store(tmp_path)
    output = store.cchia_output("after")
    output.mkdir()
    try:
        os.symlink(tmp_path, output / "link", target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create symbolic links")
    with pytest.raises(EvidenceError):
        store.add_cchia("after")


def test_cchia_cannot_be_created_over_a_file(tmp_path: Path) -> None:
    store = open_store(tmp_path)
    (tmp_path / ID / "cchia").write_text("x", encoding="utf-8")
    with pytest.raises(EvidenceError):
        store.cchia_output("before")


def test_adding_a_phase_that_never_ran_is_an_evidence_error(tmp_path: Path) -> None:
    store = open_store(tmp_path)
    store.cchia_output("before")
    with pytest.raises(EvidenceError):
        store.add_cchia("before")


def test_a_link_found_in_cchia_is_never_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, digest = sealed(tmp_path)
    real = evidence._is_link
    monkeypatch.setattr(evidence, "_is_link", lambda p: p.name == "e.json" or real(p))
    problems = verify_evidence(path, expected_manifest_sha256=digest)
    assert any("e.json': unexpected" in p for p in problems)


@pytest.mark.parametrize("limit", ["_MAX_CCHIA_FILES", "_MAX_CCHIA_DEPTH"])
def test_an_output_past_the_limits_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, limit: str
) -> None:
    store = open_store(tmp_path)
    monkeypatch.setattr(evidence, limit, 0)
    with pytest.raises(EvidenceError):
        run_fake_cchia(store, "after")
