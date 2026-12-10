"""Spike harness: result schema, aggregation and the per-case verdict (TASK-025)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

_PATH = Path(__file__).resolve().parents[1] / "spikes" / "containment" / "harness.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("spike_harness", _PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["spike_harness"] = module
    spec.loader.exec_module(module)
    return module


h = _load()


def rec(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "case": "sigstop",
        "variant": "B",
        "probe": "none",
        "rep": 1,
        "versions": {"kind": "v0.33.0", "calico": "v3.33.1"},
        "t_action": 0.0,
        "t_first_probe_fail": None,
        "t_restart": None,
        "t_revert": None,
        "t_new_pod_ready": None,
        "uid_before": "u1",
        "uid_after": "u1",
        "restart_count_before": 0,
        "restart_count_after": 0,
        "extra_step": "",
    }
    base.update(over)
    return base


def test_untouched_containment_holds() -> None:
    assert h.classify(rec()) == "holds"


def test_new_pod_uid_does_not_hold() -> None:
    assert h.classify(rec(uid_after="u2")) == "does_not_hold"
    assert h.classify(rec(uid_after="u2", extra_step="scale to 0")) == "does_not_hold"


def test_restart_count_up_after_the_action_does_not_hold() -> None:
    assert h.classify(rec(restart_count_after=1)) == "does_not_hold"
    assert h.classify(rec(restart_count_before=2, restart_count_after=3)) == "does_not_hold"


def test_a_revert_or_restart_timestamp_does_not_hold() -> None:
    assert h.classify(rec(t_revert=12.5)) == "does_not_hold"
    assert h.classify(rec(t_restart=20.0)) == "does_not_hold"


def test_holds_with_step_only_when_the_step_is_declared() -> None:
    assert h.classify(rec(extra_step="suspend Flux Kustomization")) == "holds_with_step"
    assert h.classify(rec(extra_step="   ")) == "holds"


def test_invalid_record_fails_closed() -> None:
    bad = rec()
    del bad["uid_after"]
    assert h.validate(bad)
    with pytest.raises(ValueError):
        h.classify(bad)
    assert h.validate(rec(rep=0))
    assert h.validate(rec(uid_after=""))
    assert h.validate(rec(restart_count_after="1"))
    assert h.validate(rec(t_revert="soon"))
    assert h.validate(rec(probe="grpc"))
    assert h.validate(rec()) == []


def test_aggregation_against_known_values() -> None:
    assert h.aggregate([3.0, 1.0, 2.0, None]) == {
        "n": 3,
        "missing": 1,
        "min": 1.0,
        "median": 2.0,
        "max": 3.0,
    }
    assert h.aggregate([4.0, 1.0, 2.0, 3.0])["median"] == 2.5
    assert h.aggregate([None, None]) == {
        "n": 0,
        "missing": 2,
        "min": None,
        "median": None,
        "max": None,
    }


def test_ten_repetitions_per_case() -> None:
    assert h.MIN_REPS == 10


def test_case_verdict_is_the_worst_repetition() -> None:
    held = [rec(rep=i) for i in range(1, 11)]
    assert h.case_verdict(held) == "holds"
    assert h.case_verdict([*held[:9], rec(rep=10, uid_after="u9")]) == "does_not_hold"
    step = [rec(rep=i, extra_step="pause HPA") for i in range(1, 11)]
    assert h.case_verdict(step) == "holds_with_step"


def test_case_verdict_needs_enough_repetitions_of_one_case() -> None:
    with pytest.raises(ValueError):
        h.case_verdict([rec(rep=i) for i in range(1, 10)])
    with pytest.raises(ValueError):
        h.case_verdict([rec(rep=i, probe="exec" if i == 1 else "none") for i in range(1, 11)])
    with pytest.raises(ValueError):
        h.case_verdict([rec(rep=1) for _ in range(10)])


def test_summarize_and_markdown_table() -> None:
    records = [rec(rep=i, t_first_probe_fail=float(i)) for i in range(1, 11)]
    records += [rec(case="deployment", probe="exec", rep=i, uid_after="u2") for i in range(1, 11)]
    rows = h.summarize(records)
    assert [(r["case"], r["verdict"]) for r in rows] == [
        ("deployment", "does_not_hold"),
        ("sigstop", "holds"),
    ]
    assert rows[1]["t_first_probe_fail"]["median"] == 5.5
    table = h.markdown_table(rows)
    lines = table.splitlines()
    assert lines[0].startswith("| case | variant | probe | reps | verdict |")
    assert "| sigstop | B | none | 10 | holds |" in table
    assert len(lines) == 4


# --- inconclusive: the trigger did not take place ---------------------------------


def test_a_failed_trigger_is_inconclusive_never_a_hold() -> None:
    assert "inconclusive" in h.VERDICTS
    assert h.classify(rec(trigger_failed=True)) == "inconclusive"
    assert h.classify(rec(trigger_failed=True, extra_step="out of selector")) == "inconclusive"
    assert h.classify(rec(trigger_failed=False)) == "holds"
    assert h.classify(rec()) == "holds"  # records without the field stay valid


def test_inconclusive_is_stated_not_inferred_from_timing() -> None:
    assert h.classify(rec(t_new_pod_ready=None, t_revert=None)) == "holds"
    with pytest.raises(ValueError, match="trigger_failed"):
        h.classify(rec(trigger_failed=1))


def test_inconclusive_outranks_holds_and_yields_to_does_not_hold() -> None:
    held = [rec(rep=i) for i in range(1, 11)]
    assert h.case_verdict([*held[:9], rec(rep=10, trigger_failed=True)]) == "inconclusive"
    stepped = [rec(rep=i, extra_step="s") for i in range(1, 10)]
    assert h.case_verdict([*stepped, rec(rep=10, trigger_failed=True)]) == "inconclusive"
    mixed = [rec(rep=i, trigger_failed=True) for i in range(1, 10)]
    assert h.case_verdict([*mixed, rec(rep=10, uid_after="u9")]) == "does_not_hold"


def test_markdown_table_shows_inconclusive_as_its_own_label() -> None:
    rows = h.summarize([rec(rep=i, trigger_failed=True) for i in range(1, 11)])
    assert rows[0]["verdict"] == "inconclusive"
    assert "| inconclusive |" in h.markdown_table(rows)


def test_evidence_of_undoing_wins_over_a_failed_trigger() -> None:
    assert h.classify(rec(trigger_failed=True, uid_after="u2")) == "does_not_hold"
    assert h.classify(rec(trigger_failed=True, restart_count_after=1)) == "does_not_hold"
    assert h.classify(rec(trigger_failed=True, t_restart=20.0)) == "does_not_hold"
    assert h.classify(rec(trigger_failed=True, t_revert=12.5)) == "does_not_hold"
    assert h.classify(rec(trigger_failed=True, extra_step="s", t_revert=1.0)) == "does_not_hold"
    assert h.classify(rec(trigger_failed=True)) == "inconclusive"


def test_a_lost_suspension_does_not_hold() -> None:
    # stated in the record (suspension_lost), never inferred from timing
    assert h.classify(rec(suspension_lost=True)) == "does_not_hold"
    assert h.classify(rec(suspension_lost=True, trigger_failed=True)) == "does_not_hold"
    assert h.classify(rec(suspension_lost=True, extra_step="pause")) == "does_not_hold"
    assert h.classify(rec(suspension_lost=False)) == "holds"
    assert h.classify(rec()) == "holds"  # older records without the field


def test_suspension_lost_must_be_a_boolean() -> None:
    assert "suspension_lost must be a boolean" in h.validate(rec(suspension_lost="yes"))
