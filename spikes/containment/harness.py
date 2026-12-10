"""Spike harness (TASK-025): result records, aggregation and the verdict.

One JSON record per repetition. A case (case, variant, probe) *holds* when no
repetition saw the containment undone; *holds_with_step* when it held only with
a declared extra step; *does_not_hold* when any repetition saw the pod
replaced (UID changed), restarted (restart count up, or a restart timestamp),
or the change reverted. *inconclusive* when the record states that the
triggering action did not take place (``trigger_failed: true``) and nothing
was undone, so the containment was never tested (any undoing is still
*does_not_hold*); it is never inferred from timing and never counts
as a hold. A suspension (SIGSTOP, freeze) that ended without a restart is
stated in the record (``suspension_lost: true``) and is *does_not_hold*. Missing or malformed data never counts as "holds".
Standard library only.
"""

from __future__ import annotations

import statistics
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

VERDICTS = ("holds", "holds_with_step", "inconclusive", "does_not_hold")  # best to worst
PROBES = ("none", "exec", "httpGet", "tcpSocket")
MIN_REPS = 10
TIMES = ("t_action", "t_first_probe_fail", "t_restart", "t_revert", "t_new_pod_ready")
FIELDS = (
    "case",
    "variant",
    "probe",
    "rep",
    "versions",
    *TIMES,
    "uid_before",
    "uid_after",
    "restart_count_before",
    "restart_count_after",
    "extra_step",
)


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate(record: Mapping[str, Any]) -> list[str]:
    """Return the schema errors of one record (empty when valid)."""
    errors = [f"missing field {name}" for name in FIELDS if name not in record]
    if errors:
        return errors
    for name in ("case", "variant", "uid_before", "uid_after"):
        if not isinstance(record[name], str) or not record[name]:
            errors.append(f"{name} must be a non-empty string")
    if record["probe"] not in PROBES:
        errors.append(f"probe must be one of {PROBES}")
    if not isinstance(record["rep"], int) or isinstance(record["rep"], bool) or record["rep"] < 1:
        errors.append("rep must be an integer >= 1")
    if not isinstance(record["versions"], dict):
        errors.append("versions must be an object")
    if not _is_number(record["t_action"]):
        errors.append("t_action must be a number")
    for name in TIMES[1:]:
        if record[name] is not None and not _is_number(record[name]):
            errors.append(f"{name} must be a number or null")
    for name in ("restart_count_before", "restart_count_after"):
        value = record[name]
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            errors.append(f"{name} must be an integer >= 0")
    if not isinstance(record["extra_step"], str):
        errors.append("extra_step must be a string")
    for name in ("trigger_failed", "suspension_lost"):
        if not isinstance(record.get(name, False), bool):
            errors.append(f"{name} must be a boolean")
    return errors


def classify(record: Mapping[str, Any]) -> str:
    """Verdict of one repetition. Raises ``ValueError`` on an invalid record."""
    errors = validate(record)
    if errors:
        raise ValueError("; ".join(errors))
    undone = (
        record["uid_after"] != record["uid_before"]
        or record["restart_count_after"] > record["restart_count_before"]
        or record["t_restart"] is not None
        or record["t_revert"] is not None
        or record.get("suspension_lost", False)
    )
    if undone:  # evidence of undoing wins even when the trigger failed
        return "does_not_hold"
    if record.get("trigger_failed", False):
        return "inconclusive"
    return "holds_with_step" if record["extra_step"].strip() else "holds"


def aggregate(values: Iterable[float | None]) -> dict[str, Any]:
    """min / median / max of the measured values; ``None`` counts as missing."""
    items = list(values)
    present = [float(v) for v in items if v is not None]
    if not present:
        return {"n": 0, "missing": len(items), "min": None, "median": None, "max": None}
    return {
        "n": len(present),
        "missing": len(items) - len(present),
        "min": min(present),
        "median": statistics.median(present),
        "max": max(present),
    }


def _key(record: Mapping[str, Any]) -> tuple[str, str, str]:
    return (record["case"], record["variant"], record["probe"])


def case_verdict(records: Sequence[Mapping[str, Any]], min_reps: int = MIN_REPS) -> str:
    """Worst verdict across the repetitions of a single case."""
    keys = {_key(r) for r in records}
    if len(keys) != 1:
        raise ValueError(f"records mix cases: {sorted(keys)}")
    reps = {r["rep"] for r in records}
    if len(reps) != len(records) or len(reps) < min_reps:
        raise ValueError(f"need {min_reps} distinct repetitions, got {sorted(reps)}")
    verdicts = {classify(r) for r in records}
    return max(verdicts, key=VERDICTS.index)


def summarize(
    records: Sequence[Mapping[str, Any]], min_reps: int = MIN_REPS
) -> list[dict[str, Any]]:
    """One row per case, sorted, with the verdict and the timing aggregates."""
    groups: dict[tuple[str, str, str], list[Mapping[str, Any]]] = {}
    for record in records:
        groups.setdefault(_key(record), []).append(record)
    rows: list[dict[str, Any]] = []
    for key in sorted(groups):
        group = groups[key]
        row: dict[str, Any] = {
            "case": key[0],
            "variant": key[1],
            "probe": key[2],
            "reps": len(group),
            "verdict": case_verdict(group, min_reps),
            "extra_step": sorted({r["extra_step"].strip() for r in group} - {""}),
        }
        for name in TIMES[1:]:
            row[name] = aggregate(
                None if r[name] is None else r[name] - r["t_action"] for r in group
            )
        rows.append(row)
    return rows


def _fmt(agg: Mapping[str, Any]) -> str:
    if agg["n"] == 0:
        return "-"
    return f"{agg['min']:.1f} / {agg['median']:.1f} / {agg['max']:.1f} (n={agg['n']})"


def markdown_table(rows: Sequence[Mapping[str, Any]]) -> str:
    """Markdown table; times are seconds after the action, min / median / max."""
    header = ["case", "variant", "probe", "reps", "verdict", "extra step", *TIMES[1:]]
    lines = [
        "| " + " | ".join(header) + " |",
        "|" + "---|" * len(header),
    ]
    for row in rows:
        cells = [
            row["case"],
            row["variant"],
            row["probe"],
            str(row["reps"]),
            row["verdict"],
            "; ".join(row["extra_step"]) or "-",
            *(_fmt(row[name]) for name in TIMES[1:]),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)
