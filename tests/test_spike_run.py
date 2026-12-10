"""Spike runner: per-repetition records, result files, aggregation and report (TASK-025)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

_DIR = Path(__file__).resolve().parents[1] / "spikes" / "containment"


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


rs = _load("spike_run", _DIR / "run_spike.py")

VERSIONS = {"kubectl": "v1.36.1", "server": "v1.37.0"}


def rec(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "case": "deployment",
        "variant": "rollout_restart",
        "rep": 1,
        "versions": VERSIONS,
        "t_action": 100.0,
        "uid_before": "u1",
        "uid_after": "u1",
    }
    base.update(over)
    return rs.make_record(**base)


# --- make_record ----------------------------------------------------------------


def test_record_carries_every_harness_field_and_its_verdict() -> None:
    r = rec()
    for name in rs.harness.FIELDS:
        assert name in r
    assert r["probe"] == "none"
    assert r["extra_step"] == ""
    assert r["restart_count_before"] == 0 == r["restart_count_after"]
    assert r["verdict"] == "holds"


def test_record_verdict_does_not_hold_when_the_uid_changes_or_restarts_rise() -> None:
    assert rec(uid_after="u2")["verdict"] == "does_not_hold"
    assert rec(uid_after="u2", extra_step="pause")["verdict"] == "does_not_hold"
    assert rec(restart_count_before=1, restart_count_after=2)["verdict"] == "does_not_hold"
    assert rec(t_revert=104.5)["verdict"] == "does_not_hold"


def test_record_holds_with_step_only_with_a_declared_step() -> None:
    assert rec(extra_step="deployment paused")["verdict"] == "holds_with_step"
    assert rec(extra_step="  ")["verdict"] == "holds"


def test_record_keeps_extra_times_and_observations() -> None:
    r = rec(t_first_drop=100.4, observations={"drain_rc": 1})
    assert r["t_first_drop"] == 100.4
    assert r["observations"] == {"drain_rc": 1}


def test_record_states_a_failed_trigger_as_inconclusive() -> None:
    r = rec(trigger_failed=True, extra_step="out of selector")
    assert r["trigger_failed"] is True
    assert r["verdict"] == "inconclusive"
    assert rec()["trigger_failed"] is False
    with pytest.raises(ValueError, match="trigger_failed"):
        rec(trigger_failed="yes")


def test_report_lists_inconclusive_among_the_verdicts() -> None:
    doc = rs.new_document("2026-12-10", "local-kind")
    records = [rec(rep=i, trigger_failed=True) for i in range(1, 11)]
    doc = rs.add_run(doc, "deployment", records, versions={}, started="t")
    text = rs.markdown_report(doc)
    assert "inconclusive" in text.splitlines()[3]
    assert "| inconclusive |" in text


def test_record_states_a_lost_suspension_as_undone() -> None:
    import inspect

    assert "suspension_lost" in inspect.signature(rs.make_record).parameters
    r = rec(suspension_lost=True)
    assert r["suspension_lost"] is True
    assert r["verdict"] == "does_not_hold"
    assert rec()["suspension_lost"] is False


def test_record_rejects_times_before_the_action() -> None:
    with pytest.raises(ValueError, match="before the action"):
        rec(t_revert=99.5)
    with pytest.raises(ValueError, match="before the action"):
        rec(t_first_drop=99.9)
    assert rec(uid_after="u2", t_revert=100.0)["t_revert"] == 100.0  # equal is allowed


def test_record_rejects_bad_extra_fields_and_invalid_data() -> None:
    with pytest.raises(ValueError):
        rec(first_drop=1.0)  # extra keys must be t_* times
    with pytest.raises(ValueError):
        rec(t_first_drop="soon")
    with pytest.raises(ValueError):
        rec(verdict="holds")  # the verdict is computed, never given
    with pytest.raises(ValueError):
        rec(uid_after="")
    with pytest.raises(ValueError):
        rec(rep=0)


# --- result paths ---------------------------------------------------------------


def test_result_paths_use_date_and_generic_host(tmp_path: Path) -> None:
    j, m = rs.result_paths(tmp_path, "2026-12-10", "local-kind")
    assert j == tmp_path / "2026-12-10-local-kind.json"
    assert m == tmp_path / "2026-12-10-local-kind.md"
    assert rs.DEFAULT_HOST == "local-kind"


@pytest.mark.parametrize(
    ("date", "host"),
    [
        ("2026-12-1", "local-kind"),
        ("10-12-2026", "local-kind"),
        ("2026-12-10", "My PC"),
        ("2026-12-10", "Local-Kind"),
        ("2026-12-10", "../x"),
        ("2026-12-10", ""),
    ],
)
def test_result_paths_reject_bad_date_or_host(tmp_path: Path, date: str, host: str) -> None:
    with pytest.raises(ValueError):
        rs.result_paths(tmp_path, date, host)


# --- document, runs and rows ----------------------------------------------------


def reps(n: int, **over: Any) -> list[dict[str, Any]]:
    return [rec(rep=i, **over) for i in range(1, n + 1)]


def test_add_run_appends_runs_and_checks_records() -> None:
    doc = rs.new_document("2026-12-10", "local-kind")
    doc = rs.add_run(doc, "deployment", reps(10), versions=VERSIONS, started=1.0)
    doc = rs.add_run(doc, "deployment", reps(10), versions=VERSIONS, started=2.0)
    runs = doc["cases"]["deployment"]["runs"]
    assert [r["run"] for r in runs] == [1, 2]
    fresh = rs.add_run(doc, "deployment", reps(10), versions=VERSIONS, started=3.0, fresh=True)
    assert [r["run"] for r in fresh["cases"]["deployment"]["runs"]] == [1]
    assert len(doc["cases"]["deployment"]["runs"]) == 2  # input not mutated
    with pytest.raises(ValueError):
        rs.add_run(doc, "hpa", reps(10), versions=VERSIONS, started=1.0)  # case mismatch
    tampered = reps(10)
    tampered[0]["verdict"] = "holds_with_step"
    with pytest.raises(ValueError):
        rs.add_run(doc, "deployment", tampered, versions=VERSIONS, started=1.0)


def test_shortened_window_needs_at_least_three_reps_and_a_reason() -> None:
    doc = rs.new_document("2026-12-10", "local-kind")
    short = {"rollout_restart": {"reps": 2, "window_s": 60, "planned": "600 s", "reason": "x"}}
    with pytest.raises(ValueError):
        rs.add_run(doc, "deployment", reps(2), versions=VERSIONS, started=1.0, short=short)
    short = {"rollout_restart": {"reps": 3, "window_s": 60, "planned": "600 s", "reason": ""}}
    with pytest.raises(ValueError):
        rs.add_run(doc, "deployment", reps(3), versions=VERSIONS, started=1.0, short=short)


def test_rows_aggregate_known_values_relative_to_the_action() -> None:
    records = [
        rec(
            rep=i,
            uid_after="u2",
            t_revert=100.0 + i,
            t_new_pod_ready=100.0 + 2 * i,
            t_first_drop=100.0 + i / 10,
        )
        for i in range(1, 11)
    ]
    doc = rs.add_run(
        rs.new_document("2026-12-10", "local-kind"),
        "deployment",
        records,
        versions=VERSIONS,
        started=1.0,
    )
    (row,) = rs.case_rows(doc["cases"]["deployment"])
    assert row["verdict"] == "does_not_hold"
    assert row["reps"] == 10
    assert row["t_revert"] == {"n": 10, "missing": 0, "min": 1.0, "median": 5.5, "max": 10.0}
    assert row["t_new_pod_ready"]["median"] == 11.0
    assert row["extra_times"]["t_first_drop"]["max"] == pytest.approx(1.0)
    assert row["verdicts"] == ["does_not_hold"]
    assert row["reproducible"] is None  # a single run proves nothing


def test_rows_compare_verdicts_across_runs() -> None:
    doc = rs.new_document("2026-12-10", "local-kind")
    doc = rs.add_run(doc, "deployment", reps(10), versions=VERSIONS, started=1.0)
    doc = rs.add_run(doc, "deployment", reps(10), versions=VERSIONS, started=2.0)
    (row,) = rs.case_rows(doc["cases"]["deployment"])
    assert row["verdicts"] == ["holds", "holds"]
    assert row["reproducible"] is True
    doc = rs.add_run(doc, "deployment", reps(10, uid_after="u9"), versions=VERSIONS, started=3.0)
    (row,) = rs.case_rows(doc["cases"]["deployment"])
    assert row["verdicts"] == ["holds", "holds", "does_not_hold"]
    assert row["reproducible"] is False


def test_rows_need_ten_reps_unless_the_window_was_declared_short() -> None:
    doc = rs.add_run(
        rs.new_document("2026-12-10", "local-kind"),
        "deployment",
        reps(3),
        versions=VERSIONS,
        started=1.0,
    )
    with pytest.raises(ValueError):
        rs.case_rows(doc["cases"]["deployment"])
    short = {"rollout_restart": {"reps": 3, "window_s": 120, "planned": "600 s", "reason": "time"}}
    doc = rs.add_run(
        rs.new_document("2026-12-10", "local-kind"),
        "deployment",
        reps(3),
        versions=VERSIONS,
        started=1.0,
        short=short,
    )
    (row,) = rs.case_rows(doc["cases"]["deployment"])
    assert row["reps"] == 3
    assert row["verdict"] == "holds"


def test_markdown_report_has_table_notes_short_windows_and_not_measured() -> None:
    short = {"scale_to_0": {"reps": 3, "window_s": 120, "planned": "600 s", "reason": "time"}}
    records = reps(10) + [rec(rep=i, variant="scale_to_0") for i in range(1, 4)]
    doc = rs.add_run(
        rs.new_document("2026-12-10", "local-kind"),
        "deployment",
        records,
        versions=VERSIONS,
        started=1.0,
        short=short,
        notes=["t_revert: the quarantined pod got a deletion timestamp"],
        not_measured={"drain_pdb": "needs a second node pool"},
    )
    md = rs.markdown_report(doc)
    assert "local-kind" in md and "2026-12-10" in md
    assert "| variant | probe | reps | verdict |" in md
    assert "| rollout_restart | none | 10 | holds |" in md
    assert "scale_to_0" in md and "120" in md and "600 s" in md
    assert "NOT MEASURED" in md and "drain_pdb" in md and "needs a second node pool" in md
    assert "t_revert: the quarantined pod got a deletion timestamp" in md


def test_report_round_trips_through_json(tmp_path: Path) -> None:
    doc = rs.add_run(
        rs.new_document("2026-12-10", "local-kind"),
        "deployment",
        reps(10),
        versions=VERSIONS,
        started=1.0,
    )
    j, m = rs.result_paths(tmp_path, "2026-12-10", "local-kind")
    rs.write_report(doc, j, m)
    assert rs.load_document(j, "2026-12-10", "local-kind") == doc
    assert json.loads(j.read_text(encoding="utf-8"))["host"] == "local-kind"
    assert m.read_text(encoding="utf-8") == rs.markdown_report(doc)
    assert rs.load_document(tmp_path / "missing.json", "2026-12-10", "local-kind") == (
        rs.new_document("2026-12-10", "local-kind")
    )


# --- pure cluster-data helpers --------------------------------------------------


def test_parse_time_reads_rfc3339() -> None:
    assert rs.parse_time("1970-01-01T00:00:10Z") == 10.0
    assert rs.parse_time("1970-01-01T00:00:10.500000Z") == 10.5
    assert rs.parse_time(None) is None


def pod(
    name: str,
    uid: str,
    *,
    ready: bool = True,
    deleting: bool = False,
    labels: dict[str, str] | None = None,
    node: str = "w1",
    restarts: int = 0,
) -> dict[str, Any]:
    meta: dict[str, Any] = {"name": name, "uid": uid, "labels": labels or {}}
    if deleting:
        meta["deletionTimestamp"] = "1970-01-01T00:00:10Z"
    return {
        "metadata": meta,
        "spec": {"nodeName": node},
        "status": {
            "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
            "containerStatuses": [{"name": "agent", "restartCount": restarts}],
        },
    }


def test_pod_view_extracts_what_the_cases_need() -> None:
    v = rs.pod_view(pod("p", "u1", labels={"a": "b"}, restarts=2))
    assert v == {
        "name": "p",
        "uid": "u1",
        "labels": {"a": "b"},
        "ready": True,
        "deleting": False,
        "node": "w1",
        "restarts": 2,
    }
    assert rs.pod_view(pod("p", "u1", ready=False, deleting=True))["ready"] is False
    assert rs.pod_view(pod("p", "u1", deleting=True))["deleting"] is True
    bare = {"metadata": {"name": "p", "uid": "u"}, "spec": {}, "status": {}}
    assert rs.pod_view(bare)["ready"] is False and rs.pod_view(bare)["restarts"] == 0


# --- watch_while: polling covers the trigger loop -------------------------------


def test_watch_while_polls_during_and_after_the_triggers() -> None:
    import threading
    import time as _time

    seen: list[int] = []
    fired: list[int] = []
    lock = threading.Lock()

    def trigger_all() -> None:
        for i in range(3):
            with lock:
                fired.append(i)
            _time.sleep(0.05)

    def poll() -> bool:
        with lock:
            seen.append(len(fired))
            return len(fired) == 3

    rs.watch_while(trigger_all, poll, 0.01)
    assert seen[0] < 3  # a poll ran while the triggers were still being sent
    assert seen[-1] == 3


def test_watch_while_keeps_polling_until_the_poll_is_satisfied() -> None:
    calls = {"n": 0}

    def poll() -> bool:
        calls["n"] += 1
        return calls["n"] >= 5

    rs.watch_while(lambda: None, poll, 0.0)
    assert calls["n"] == 5


def test_watch_while_reraises_a_trigger_failure() -> None:
    def boom() -> None:
        raise RuntimeError("kubectl failed")

    with pytest.raises(RuntimeError, match="kubectl failed"):
        rs.watch_while(boom, lambda: True, 0.0)


# --- re-running chosen subcases and refreshing notes ---------------------------


def test_parse_only_reads_variant_probe_pairs() -> None:
    assert hasattr(rs, "parse_only")
    assert rs.parse_only("A/none,B/httpGet") == {("A", "none"), ("B", "httpGet")}
    assert rs.parse_only("") is None
    for bad in ("A", "A/", "/none", "A/none,,B/exec"):
        with pytest.raises(ValueError):
            rs.parse_only(bad)


def test_replace_records_swaps_only_the_rerun_subcases_of_one_run() -> None:
    assert hasattr(rs, "replace_records")
    doc = rs.new_document("2026-12-10", "local-kind")
    first = reps(10) + reps(10, variant="scale_to_0")
    doc = rs.add_run(doc, "deployment", first, versions=VERSIONS, started=1.0, notes=["old"])
    doc = rs.add_run(doc, "deployment", first, versions=VERSIONS, started=2.0)
    new = reps(10, variant="scale_to_0", uid_after="u2")
    out = rs.replace_records(
        doc, "deployment", 2, new, versions=VERSIONS, started=5.0, notes=["new"]
    )
    run1, run2 = out["cases"]["deployment"]["runs"]
    assert run1 == doc["cases"]["deployment"]["runs"][0]  # other runs untouched
    kept = [r for r in run2["records"] if r["variant"] == "rollout_restart"]
    swapped = [r for r in run2["records"] if r["variant"] == "scale_to_0"]
    assert len(kept) == 10 and all(r["verdict"] == "holds" for r in kept)
    assert len(swapped) == 10 and all(r["verdict"] == "does_not_hold" for r in swapped)
    assert run2["started"] == 2.0
    assert run2["replaced"] == [
        {"subcases": ["scale_to_0/none"], "started": 5.0, "versions": VERSIONS}
    ]
    assert out["cases"]["deployment"]["notes"] == ["new"]  # notes replaced, not merged
    assert len(doc["cases"]["deployment"]["runs"][1]["records"]) == 20  # input not mutated
    with pytest.raises(ValueError):
        rs.replace_records(doc, "deployment", 3, new, versions=VERSIONS, started=5.0)
    with pytest.raises(ValueError):
        rs.replace_records(doc, "hpa", 1, new, versions=VERSIONS, started=5.0)
    tampered = reps(10, variant="scale_to_0")
    tampered[0]["verdict"] = "does_not_hold"
    with pytest.raises(ValueError):
        rs.replace_records(doc, "deployment", 1, tampered, versions=VERSIONS, started=5.0)


def test_refresh_notes_replaces_notes_and_labels_the_variants() -> None:
    assert hasattr(rs, "refresh_notes")
    doc = rs.add_run(
        rs.new_document("2026-12-10", "local-kind"),
        "deployment",
        reps(10),
        versions=VERSIONS,
        started=1.0,
        notes=["stale"],
    )
    out = rs.refresh_notes(
        doc, "deployment", ["fresh"], labels={"rollout_restart": "not containment"}
    )
    entry = out["cases"]["deployment"]
    assert entry["notes"] == ["fresh"] and entry["labels"] == {"rollout_restart": "not containment"}
    assert entry["runs"] == doc["cases"]["deployment"]["runs"]
    md = rs.markdown_report(out)
    assert "| rollout_restart (not containment) | none | 10 | holds |" in md
    assert "stale" not in md
    with pytest.raises(ValueError):
        rs.refresh_notes(doc, "hpa", ["x"])
