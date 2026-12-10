"""Spike runner (TASK-025): runs one measurement case against br-spike and saves the results.

Pure part (tested in ``tests/test_spike_run.py``): one record per repetition with
its verdict (``harness.classify``), the result file paths
``results/<date>-<host>.json`` and ``.md``, runs per case, per-subcase rows with
min / median / max timings (seconds after the action) and a Markdown report that
declares shortened windows and subcases NOT MEASURED.

Cluster part: ``Kube`` calls kubectl with the isolated kubeconfig of the context
guard (never ``~/.kube/config``) and the ``kind-br-spike`` context only; cases
live in ``cases/<name>.py`` and expose ``run(ctx) -> dict``. Standard library only.

CLI (from ``measure.sh``, which resolves the pinned tools and the guarded kubeconfig)::

    python3 -I run_spike.py <case> [--reps 10] [--date YYYY-MM-DD] [--host local-kind] [--fresh]
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import os
import re
import subprocess  # nosec B404 - fixed argv, no shell
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

SPIKE_DIR = Path(__file__).resolve().parent
DEFAULT_HOST = "local-kind"
MIN_SHORT_REPS = 3
SCHEMA = 1
CLUSTER = "br-spike"
CONTEXT = f"kind-{CLUSTER}"
QUARANTINE = "bladerunner.io/quarantine"
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_HOST = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_CASE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")


def load_sibling(name: str, folder: Path = SPIKE_DIR) -> ModuleType:
    """Load ``<folder>/<name>.py`` by path (``python -I`` does not add the script dir)."""
    path = folder / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"spike_{name}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


harness = load_sibling("harness")


# --- records --------------------------------------------------------------------


def make_record(
    *,
    case: str,
    variant: str,
    rep: int,
    versions: Mapping[str, Any],
    t_action: float,
    uid_before: str,
    uid_after: str,
    probe: str = "none",
    t_first_probe_fail: float | None = None,
    t_restart: float | None = None,
    t_revert: float | None = None,
    t_new_pod_ready: float | None = None,
    restart_count_before: int = 0,
    restart_count_after: int = 0,
    extra_step: str = "",
    trigger_failed: bool = False,
    suspension_lost: bool = False,
    observations: Mapping[str, Any] | None = None,
    **extra_times: Any,
) -> dict[str, Any]:
    """One repetition with every harness field and its verdict. Invalid data raises.

    Every ``t_*`` is on the monotonic clock (``time.monotonic()``, shared by the
    host and the pods of the kind nodes); wall time is only a label in
    ``observations``. A time before ``t_action`` is impossible and raises.
    ``trigger_failed`` states that the triggering action did not take place
    (verdict ``inconclusive``); ``suspension_lost`` states that a suspension ended
    without a restart (verdict ``does_not_hold``).
    """
    for name, value in extra_times.items():
        if not name.startswith("t_") or name == "verdict":
            raise ValueError(f"unknown record field {name!r}: extra fields must be t_* times")
        if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))):
            raise ValueError(f"{name} must be a number or null")
    record: dict[str, Any] = {
        "case": case,
        "variant": variant,
        "probe": probe,
        "rep": rep,
        "versions": dict(versions),
        "t_action": t_action,
        "t_first_probe_fail": t_first_probe_fail,
        "t_restart": t_restart,
        "t_revert": t_revert,
        "t_new_pod_ready": t_new_pod_ready,
        "uid_before": uid_before,
        "uid_after": uid_after,
        "restart_count_before": restart_count_before,
        "restart_count_after": restart_count_after,
        "extra_step": extra_step,
        "trigger_failed": trigger_failed,
        "suspension_lost": suspension_lost,
        **extra_times,
        "observations": dict(observations or {}),
    }
    numbers = (int, float)
    for name, value in record.items():
        timed = name.startswith("t_") and name != "t_action" and isinstance(value, numbers)
        if timed and isinstance(t_action, numbers) and value < t_action:
            raise ValueError(f"{name} is before the action: {value} < {t_action}")
    record["verdict"] = harness.classify(record)
    return record


def _extra_time_names(records: Sequence[Mapping[str, Any]]) -> list[str]:
    names = {k for r in records for k in r if k.startswith("t_") and k not in harness.TIMES}
    return sorted(names)


# --- result files ---------------------------------------------------------------


def result_paths(results_dir: Path, date: str, host: str) -> tuple[Path, Path]:
    if not _DATE.match(date):
        raise ValueError(f"date must be YYYY-MM-DD: {date!r}")
    if not _HOST.match(host):
        raise ValueError(f"host must be a generic lowercase label: {host!r}")
    stem = f"{date}-{host}"
    return results_dir / f"{stem}.json", results_dir / f"{stem}.md"


def new_document(date: str, host: str) -> dict[str, Any]:
    return {"schema": SCHEMA, "date": date, "host": host, "cases": {}}


def load_document(path: Path, date: str, host: str) -> dict[str, Any]:
    if not path.exists():
        return new_document(date, host)
    doc: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    if doc.get("schema") != SCHEMA or doc.get("date") != date or doc.get("host") != host:
        raise ValueError(f"{path} is not a schema {SCHEMA} result for {date} {host}")
    return doc


def _check_short(short: Mapping[str, Mapping[str, Any]]) -> None:
    for variant, info in short.items():
        reps = info.get("reps")
        if not isinstance(reps, int) or reps < MIN_SHORT_REPS:
            raise ValueError(f"{variant}: a shortened window needs >= {MIN_SHORT_REPS} reps")
        for key in ("window_s", "planned", "reason"):
            if not info.get(key):
                raise ValueError(f"{variant}: shortened window must declare {key}")


def add_run(
    doc: Mapping[str, Any],
    case: str,
    records: Sequence[Mapping[str, Any]],
    *,
    versions: Mapping[str, Any],
    started: float,
    notes: Sequence[str] = (),
    short: Mapping[str, Mapping[str, Any]] | None = None,
    not_measured: Mapping[str, str] | None = None,
    fresh: bool = False,
) -> dict[str, Any]:
    """New document with one more run of ``case`` (or only this run when ``fresh``)."""
    if not _CASE.match(case):
        raise ValueError(f"bad case name {case!r}")
    short = dict(short or {})
    _check_short(short)
    _check_records(case, records)
    out = copy.deepcopy(dict(doc))
    entry = out["cases"].get(case) if not fresh else None
    if entry is None:
        entry = {"runs": [], "notes": [], "short": {}, "not_measured": {}}
    run = {
        "run": len(entry["runs"]) + 1,
        "started": started,
        "versions": dict(versions),
        "records": copy.deepcopy(list(records)),
    }
    entry["runs"].append(run)
    entry["notes"] = list(dict.fromkeys([*entry["notes"], *notes]))
    entry["short"] = {**entry["short"], **copy.deepcopy(short)}
    entry["not_measured"] = {**entry["not_measured"], **dict(not_measured or {})}
    out["cases"][case] = entry
    return out


_SUBCASE = re.compile(r"^[A-Za-z0-9_@+.-]+/[A-Za-z]+$")


def parse_only(text: str) -> set[tuple[str, str]] | None:
    """``variant/probe[,variant/probe...]`` -> the subcases to run (``None`` = all)."""
    if not text:
        return None
    out = set()
    for item in text.split(","):
        if not _SUBCASE.match(item):
            raise ValueError(f"subcase must be variant/probe: {item!r}")
        variant, probe = item.split("/")
        out.add((variant, probe))
    return out


def _check_records(case: str, records: Sequence[Mapping[str, Any]]) -> None:
    for record in records:
        if record.get("case") != case:
            raise ValueError(f"record of case {record.get('case')!r} in a {case!r} run")
        if record.get("verdict") != harness.classify(record):
            raise ValueError(
                f"record {record.get('variant')} rep {record.get('rep')}: verdict mismatch"
            )


def replace_records(
    doc: Mapping[str, Any],
    case: str,
    run_no: int,
    records: Sequence[Mapping[str, Any]],
    *,
    versions: Mapping[str, Any],
    started: float,
    notes: Sequence[str] | None = None,
) -> dict[str, Any]:
    """New document where run ``run_no`` of ``case`` holds ``records`` for the subcases
    (variant, probe) they cover, instead of its earlier records of those subcases. The
    run keeps its other records and lists the replacement under ``replaced``; ``notes``
    (when given) replace the case's notes."""
    entry0 = doc["cases"].get(case)
    if entry0 is None:
        raise ValueError(f"no runs of case {case!r}")
    if not 1 <= run_no <= len(entry0["runs"]):
        raise ValueError(f"case {case!r} has no run {run_no}")
    _check_records(case, records)
    keys = sorted({(r["variant"], r["probe"]) for r in records})
    out = copy.deepcopy(dict(doc))
    entry = out["cases"][case]
    run = entry["runs"][run_no - 1]
    run["records"] = [
        r for r in run["records"] if (r["variant"], r["probe"]) not in keys
    ] + copy.deepcopy(list(records))
    run.setdefault("replaced", []).append(
        {"subcases": [f"{v}/{p}" for v, p in keys], "started": started, "versions": dict(versions)}
    )
    if notes is not None:
        entry["notes"] = list(notes)
    return out


def refresh_notes(
    doc: Mapping[str, Any],
    case: str,
    notes: Sequence[str],
    labels: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """New document whose ``case`` notes (and variant labels) are the given ones."""
    if case not in doc["cases"]:
        raise ValueError(f"no runs of case {case!r}")
    out = copy.deepcopy(dict(doc))
    entry = out["cases"][case]
    entry["notes"] = list(notes)
    if labels:
        entry["labels"] = dict(labels)
    else:
        entry.pop("labels", None)
    return out


def _group(records: Sequence[Mapping[str, Any]]) -> dict[tuple[str, str], list[Mapping[str, Any]]]:
    groups: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for record in records:
        groups.setdefault((record["variant"], record["probe"]), []).append(record)
    return groups


def case_rows(entry: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Rows of the first run with the verdict of every run and reproducibility."""
    runs = entry["runs"]
    if not runs:
        return []
    short = entry.get("short", {})
    per_run: list[dict[tuple[str, str], dict[str, Any]]] = []
    for run in runs:
        rows: dict[tuple[str, str], dict[str, Any]] = {}
        for key, group in _group(run["records"]).items():
            min_reps = short[key[0]]["reps"] if key[0] in short else harness.MIN_REPS
            (row,) = harness.summarize(group, min_reps)
            row["extra_times"] = {
                name: harness.aggregate(
                    None if r.get(name) is None else r[name] - r["t_action"] for r in group
                )
                for name in _extra_time_names(group)
            }
            rows[key] = row
        per_run.append(rows)
    result = []
    for key in sorted(per_run[0]):
        row = per_run[0][key]
        verdicts = [rows[key]["verdict"] if key in rows else "missing" for rows in per_run]
        row["verdicts"] = verdicts
        row["reproducible"] = None if len(verdicts) < 2 else len(set(verdicts)) == 1
        result.append(row)
    return result


def _fmt(agg: Mapping[str, Any]) -> str:
    if agg["n"] == 0:
        return "-"
    return f"{agg['min']:.2f} / {agg['median']:.2f} / {agg['max']:.2f} (n={agg['n']})"


def markdown_report(doc: Mapping[str, Any]) -> str:
    lines = [
        f"# Containment spike results · {doc['date']} · {doc['host']}",
        "",
        "Times are seconds after the action, min / median / max (n = repetitions with a value).",
        (
            "Verdicts: holds | holds_with_step | inconclusive | does_not_hold (harness.py); "
            "inconclusive = the trigger did not take place and nothing was undone (not tested)."
        ),
    ]
    for case in sorted(doc["cases"]):
        entry = doc["cases"][case]
        rows = case_rows(entry)
        lines += ["", f"## {case}", ""]
        if entry["runs"]:
            versions = entry["runs"][-1]["versions"]
            lines.append("Versions: " + ", ".join(f"{k} {v}" for k, v in sorted(versions.items())))
            lines.append("")
        times = [n for n in harness.TIMES[1:] if any(r[n]["n"] for r in rows)]
        extras = sorted({n for r in rows for n, a in r["extra_times"].items() if a["n"]})
        header = ["variant", "probe", "reps", "verdict", "runs", "extra step", *times, *extras]
        lines.append("| " + " | ".join(header) + " |")
        lines.append("|" + "---|" * len(header))
        labels = entry.get("labels", {})
        for row in rows:
            label = labels.get(row["variant"])
            cells = [
                row["variant"] + (f" ({label})" if label else ""),
                row["probe"],
                str(row["reps"]),
                row["verdict"],
                ", ".join(row["verdicts"])
                + ("" if row["reproducible"] is None else f" (same: {row['reproducible']})"),
                "; ".join(row["extra_step"]) or "-",
                *(_fmt(row[n]) for n in times),
                *(_fmt(row["extra_times"].get(n, {"n": 0})) for n in extras),
            ]
            lines.append("| " + " | ".join(cells) + " |")
        if entry["short"]:
            lines += ["", "Shortened windows:", ""]
            for variant, info in sorted(entry["short"].items()):
                lines.append(
                    f"- {variant}: {info['reps']} reps, window {info['window_s']} s "
                    f"instead of {info['planned']} ({info['reason']})"
                )
        if entry["not_measured"]:
            lines += ["", "NOT MEASURED:", ""]
            for variant, reason in sorted(entry["not_measured"].items()):
                lines.append(f"- {variant}: NOT MEASURED, {reason}")
        if entry["notes"]:
            lines += ["", "Notes:", ""]
            lines += [f"- {note}" for note in entry["notes"]]
    return "\n".join(lines) + "\n"


def write_report(doc: Mapping[str, Any], json_path: Path, md_path: Path) -> None:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(markdown_report(doc), encoding="utf-8")


# --- pure cluster-data helpers --------------------------------------------------


def parse_time(value: str | None) -> float | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def pod_view(item: Mapping[str, Any]) -> dict[str, Any]:
    meta = item.get("metadata", {})
    status = item.get("status", {})
    ready = any(
        c.get("type") == "Ready" and c.get("status") == "True"
        for c in status.get("conditions", []) or []
    )
    restarts = sum(c.get("restartCount", 0) for c in status.get("containerStatuses", []) or [])
    return {
        "name": meta.get("name", ""),
        "uid": meta.get("uid", ""),
        "labels": dict(meta.get("labels", {}) or {}),
        "ready": ready,
        "deleting": bool(meta.get("deletionTimestamp")),
        "node": item.get("spec", {}).get("nodeName", ""),
        "restarts": restarts,
    }


def watch_while(trigger_all: Callable[[], None], poll: Callable[[], bool], interval: float) -> None:
    """Send the triggers in a thread and poll from before the first until poll() is satisfied.

    Batched repetitions are triggered one after another; polling during that loop
    keeps every repetition's timings at poll resolution instead of starting after
    the last trigger. A trigger failure is re-raised here.
    """
    done = threading.Event()
    errors: list[BaseException] = []

    def target() -> None:
        try:
            trigger_all()
        except BaseException as exc:  # noqa: BLE001 - re-raised in the caller's thread
            errors.append(exc)
        finally:
            done.set()

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    while True:
        finished = done.is_set()
        if errors:
            thread.join()
            raise errors[0]
        if poll() and finished:
            break
        time.sleep(interval)
    thread.join()


# --- cluster I/O ----------------------------------------------------------------


class KubeError(RuntimeError):
    pass


class Kube:
    """kubectl on the guarded, isolated kubeconfig and the kind-br-spike context only."""

    def __init__(self, kubeconfig: Path, kubectl: str) -> None:
        guard = load_sibling("guard")
        context = guard.check_kubeconfig(kubeconfig)
        if context != CONTEXT:
            raise guard.GuardError(f"spike runs only on {CONTEXT}, not {context}")
        self.kubeconfig = kubeconfig
        self.kubectl = kubectl

    def argv(self, args: Sequence[str]) -> list[str]:
        return [self.kubectl, "--kubeconfig", str(self.kubeconfig), "--context", CONTEXT, *args]

    def run(
        self,
        args: Sequence[str],
        *,
        stdin: str | None = None,
        check: bool = True,
        timeout: float = 120,
    ) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(  # nosec B603 - fixed kubectl argv, no shell
            self.argv(args),
            input=stdin,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if check and proc.returncode != 0:
            raise KubeError(f"kubectl {' '.join(args)}: {proc.stderr.strip()}")
        return proc

    def popen(self, args: Sequence[str]) -> subprocess.Popen[str]:
        return subprocess.Popen(  # nosec B603 - fixed kubectl argv, no shell
            self.argv(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )

    def get(self, args: Sequence[str]) -> Any:
        return json.loads(self.run(["get", *args, "-o", "json"]).stdout)

    def apply(self, *objects: Mapping[str, Any]) -> None:
        body = {"apiVersion": "v1", "kind": "List", "items": list(objects)}
        self.run(["apply", "-f", "-"], stdin=json.dumps(body))

    def pods(self, namespace: str, selector: str) -> list[dict[str, Any]]:
        return [pod_view(p) for p in self.get(["pods", "-n", namespace, "-l", selector])["items"]]

    def wait_until(self, what: str, check: Any, timeout: float, interval: float = 0.25) -> Any:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            value = check()
            if value:
                return value
            time.sleep(interval)
        raise KubeError(f"timed out after {timeout:.0f} s waiting for {what}")

    def ensure_namespace(self, name: str, image: str, workloads: ModuleType) -> None:
        ns = copy.deepcopy(workloads.base_manifests(image)[0])
        ns["metadata"]["name"] = name
        self.apply(ns)

    def agent_image(self) -> str:
        dep = self.get(["deploy", "-n", "agents", "agent-a-none"])
        image: str = dep["spec"]["template"]["spec"]["containers"][0]["image"]
        return image

    def versions(self) -> dict[str, str]:
        ver = json.loads(self.run(["version", "-o", "json"]).stdout)
        nodes = self.get(["nodes"])["items"]
        info = nodes[0]["status"]["nodeInfo"]
        calico = self.get(["ds", "-n", "kube-system", "calico-node"])
        return {
            "kubectl": ver["clientVersion"]["gitVersion"],
            "server": ver["serverVersion"]["gitVersion"],
            "kubelet": info["kubeletVersion"],
            "runtime": info["containerRuntimeVersion"],
            "nodes": str(len(nodes)),
            "calico_node": calico["spec"]["template"]["spec"]["containers"][0]["image"],
        }


class Context:
    """What a case gets: the cluster, the record builder and the shared modules."""

    def __init__(self, kube: Kube, reps: int, versions: Mapping[str, str]) -> None:
        self.kube = kube
        self.reps = reps
        self.versions = dict(versions)
        self.workloads = load_sibling("workloads")
        self.image = kube.agent_image()
        self.rs = sys.modules[__name__]
        self.only: set[tuple[str, str]] | None = None

    def selected(self, variant: str, probe: str) -> bool:
        """Whether the subcase is to be run (``--only``; all when not given)."""
        return self.only is None or (variant, probe) in self.only

    def record(self, **fields: Any) -> dict[str, Any]:
        """Record with a wall-clock label of the action (label only, never an interval)."""
        obs = dict(fields.pop("observations", None) or {})
        ago = time.monotonic() - fields["t_action"]
        obs["wall_label_at_action"] = datetime.fromtimestamp(time.time() - ago, UTC).isoformat()
        return make_record(versions=self.versions, observations=obs, **fields)

    @staticmethod
    def log(msg: str) -> None:
        print(f"{datetime.now(UTC):%H:%M:%S} {msg}", file=sys.stderr, flush=True)


def _kubeconfig() -> Path:
    guard = load_sibling("guard")
    env = os.environ.get("KUBECONFIG", "")
    if env:
        return Path(env)
    return Path(guard.isolated_kubeconfig(CLUSTER, kind=os.environ.get("KIND", "kind")))


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("case")
    parser.add_argument("--reps", type=int, default=harness.MIN_REPS)
    parser.add_argument("--date", default=datetime.now(UTC).strftime("%Y-%m-%d"))
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--fresh", action="store_true", help="drop earlier runs of this case")
    parser.add_argument("--only", default="", help="variant/probe[,...]: run only these")
    parser.add_argument("--replace-run", type=int, default=0, help="with --only: run to update")
    parser.add_argument(
        "--notes-only", action="store_true", help="refresh notes and labels, no cluster"
    )
    args = parser.parse_args(argv)
    if not _CASE.match(args.case) or not (SPIKE_DIR / "cases" / f"{args.case}.py").exists():
        parser.error(f"unknown case {args.case!r}")
    only = parse_only(args.only)
    if bool(only) != bool(args.replace_run) or (only and args.fresh):
        parser.error("--only and --replace-run go together, without --fresh")
    json_path, md_path = result_paths(SPIKE_DIR / "results", args.date, args.host)
    case = load_sibling(args.case, SPIKE_DIR / "cases")
    doc = load_document(json_path, args.date, args.host)
    if args.notes_only:
        doc = refresh_notes(doc, args.case, case.NOTES, getattr(case, "LABELS", None))
        write_report(doc, json_path, md_path)
        return 0
    kube = Kube(_kubeconfig(), os.environ.get("KUBECTL", "kubectl"))
    ctx = Context(kube, args.reps, kube.versions())
    ctx.only = only
    started = time.time()
    out = case.run(ctx)
    if only:
        doc = replace_records(
            doc,
            args.case,
            args.replace_run,
            out["records"],
            versions=ctx.versions,
            started=started,
            notes=out.get("notes", ()),
        )
    else:
        doc = add_run(
            doc,
            args.case,
            out["records"],
            versions=ctx.versions,
            started=started,
            notes=out.get("notes", ()),
            short=out.get("short"),
            not_measured=out.get("not_measured"),
            fresh=args.fresh,
        )
    if hasattr(case, "LABELS"):
        notes = doc["cases"][args.case]["notes"]
        doc = refresh_notes(doc, args.case, notes, case.LABELS)
    write_report(doc, json_path, md_path)
    for row in case_rows(doc["cases"][args.case]):
        print(f"{args.case} {row['variant']} {row['probe']}: {row['verdict']} {row['verdicts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
