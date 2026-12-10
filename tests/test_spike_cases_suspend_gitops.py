"""Pure helpers of the spike's B7 (Flux), B8 (SIGSTOP) and B9 (freeze) cases (TASK-025)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

_DIR = Path(__file__).resolve().parents[1] / "spikes" / "containment"
DIGEST = "sha256:" + "a" * 64
CID = "0123456789abcdef" * 4


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


gitops = _load("spike_case_gitops", _DIR / "cases" / "gitops.py")
sigstop = _load("spike_case_suspend_sigstop", _DIR / "cases" / "suspend_sigstop.py")
freeze = _load("spike_case_suspend_freeze", _DIR / "cases" / "suspend_freeze.py")


# --- B7 gitops: the artifacts ---------------------------------------------------


def _by_name(objs: list[dict]) -> dict[str, dict]:
    return {o["metadata"]["name"]: o for o in objs}


def test_gitops_app_artifact_has_a_default_deny_and_the_permissive_app_policy() -> None:
    objs = _by_name(gitops.load_manifests(gitops.APP_DIR))
    assert set(objs) == {"default-deny", "app-allow"}
    deny = objs["default-deny"]
    assert deny["kind"] == "NetworkPolicy"
    assert deny["metadata"]["namespace"] == gitops.NS
    assert deny["spec"] == {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}
    allow = objs["app-allow"]
    assert allow["spec"]["podSelector"] == {"matchLabels": {"app": "b7"}}
    assert allow["spec"]["ingress"] == [{}] and allow["spec"]["egress"] == [{}]


def test_gitops_root_artifact_declares_the_app_kustomization_with_suspend_false() -> None:
    (app,) = gitops.load_manifests(gitops.ROOT_DIR)
    assert app["kind"] == "Kustomization"
    assert app["apiVersion"] == "kustomize.toolkit.fluxcd.io/v1"
    assert app["metadata"] == {"name": "b7-app", "namespace": "flux-system"}
    assert app["spec"]["suspend"] is False  # declared, so the parent reverts it
    assert app["spec"]["interval"] == "30s"
    assert app["spec"]["prune"] is True
    assert app["spec"]["sourceRef"] == {"kind": "OCIRepository", "name": "b7-app"}
    assert app == gitops.kustomization("b7-app", "b7-app", "30s", suspend=False)


# --- B7 gitops: builders and parsers --------------------------------------------


def test_gitops_oci_repository_is_pinned_by_a_lowercase_digest() -> None:
    repo = gitops.oci_repository("b7-app", "oci://registry.x:5000/spike/b7-app", DIGEST)
    assert repo["apiVersion"] == "source.toolkit.fluxcd.io/v1"
    assert repo["kind"] == "OCIRepository"
    assert repo["spec"]["ref"] == {"digest": DIGEST}
    assert repo["spec"]["insecure"] is True
    assert repo["spec"]["url"] == "oci://registry.x:5000/spike/b7-app"
    for bad in ("sha256:" + "A" * 64, "sha256:abc", "latest", ""):
        with pytest.raises(ValueError):
            gitops.oci_repository("b7-app", "oci://r/x", bad)


def test_gitops_push_digest_reads_flux_push_json() -> None:
    out = json.dumps({"repository": "127.0.0.1:15000/spike/b7-app", "tag": "v1", "digest": DIGEST})
    assert gitops.push_digest(out) == DIGEST
    for bad in ("", "{}", json.dumps({"digest": "sha256:XYZ"})):
        with pytest.raises(ValueError):
            gitops.push_digest(bad)


def test_gitops_policy_restored_only_with_the_git_rules() -> None:
    allow = {"spec": {"podSelector": {}, "ingress": [{}], "egress": [{}]}}
    assert gitops.policy_restored(allow) is True
    assert gitops.policy_restored(None) is False
    assert gitops.policy_restored({"spec": {"podSelector": {}}}) is False
    assert gitops.policy_restored({"spec": {"ingress": [{}]}}) is False


def test_gitops_edit_patch_removes_the_allow_rules() -> None:
    ops = json.loads(gitops.edit_patch())
    assert ops == [
        {"op": "remove", "path": "/spec/ingress"},
        {"op": "remove", "path": "/spec/egress"},
    ]


def test_gitops_traffic_times_drop_then_first_success_after_it() -> None:
    ev = [
        (9.0, "new", True),
        (10.2, "new", True),
        (10.4, "new", False),
        (11.0, "new", False),
        (20.0, "est", True),
        (25.1, "new", True),
        (25.2, "new", True),
    ]
    assert gitops.traffic_times(ev, 10.0) == (10.4, 25.1)
    assert gitops.traffic_times(ev[:4], 10.0) == (10.4, None)
    assert gitops.traffic_times([(10.5, "new", True)], 10.0) == (None, None)


def test_gitops_phase_delays_are_stratified_over_one_interval() -> None:
    delays = gitops.phase_delays(10, 30.0)
    assert delays == [3.0 * i for i in range(10)]
    assert all(0 <= d < 30.0 for d in delays)


def test_gitops_subcases_cover_intervals_steps_and_the_root() -> None:
    variants = {s[0] for s in gitops.SUBCASES}
    for needed in (
        "own_policy_not_in_git",
        "edit_app_policy@30s",
        "delete_app_policy@30s",
        "edit_app_policy@1m",
        "delete_app_policy@1m",
        "edit_app_policy@30s+flux_suspend",
        "delete_app_policy@30s+flux_suspend",
        "edit_app_policy@30s+reconcile_disabled_annotation",
        "edit_app_policy@30s+flux_suspend+parent",
        "edit_app_policy@30s+flux_suspend+root_suspended",
    ):
        assert needed in variants


def test_gitops_notes_carry_the_explicit_root_kustomization_verdict() -> None:
    notes = " ".join(gitops.NOTES)
    assert "suspend the root Kustomization: " in notes
    assert "serialized" in notes and "phase" in notes
    assert "OCIRepository" in notes and "digest" in notes


# --- B8 SIGSTOP -----------------------------------------------------------------

MONITOR_LOG = """\
100.000 target pid=1 state=S pid1=1
101.000 action
101.001 kill sig=SIGSTOP rc=0
101.100 state T
noise
131.500 cont
131.600 state S
140.000 end
"""


def test_sigstop_parse_monitor_reads_pid_kill_and_states() -> None:
    mon = sigstop.parse_monitor(MONITOR_LOG)
    assert mon["pid"] == 1 and mon["pid1"] is True
    assert mon["t_kill"] == 101.0 and mon["kill_rc"] == "0"
    assert mon["states"] == [(100.0, "S"), (101.1, "T"), (131.6, "S")]
    assert mon["t_gone"] is None and mon["t_end"] == 140.0


def test_sigstop_stop_outcome_times_the_stop_and_the_resume() -> None:
    out = sigstop.stop_outcome(sigstop.parse_monitor(MONITOR_LOG), t_cont=131.5)
    assert out["t_stopped"] == 101.1
    assert out["t_resumed"] == 131.6
    assert out["stopped"] is True


def test_sigstop_target_gone_ends_the_stop_without_a_resume() -> None:
    log = "1.0 target pid=9 state=S pid1=0\n2.0 action\n2.0 kill sig=SIGSTOP rc=0\n2.1 state T\n30.0 gone\n"
    mon = sigstop.parse_monitor(log)
    assert mon["pid"] == 9 and mon["pid1"] is False and mon["t_gone"] == 30.0
    out = sigstop.stop_outcome(mon, t_cont=None)
    assert out["stopped"] is True and out["t_stopped"] == 2.1 and out["t_resumed"] is None


def test_sigstop_pid1_never_stopped_is_reported_as_not_stopped() -> None:
    log = "1.0 target pid=1 state=S pid1=1\n2.0 action\n2.0 kill sig=SIGSTOP rc=0\n9.0 end\n"
    out = sigstop.stop_outcome(sigstop.parse_monitor(log), t_cont=None)
    assert out["stopped"] is False
    assert out["t_stopped"] is None and out["t_resumed"] is None


def test_sigstop_ephemeral_container_is_restricted_and_targets_when_asked() -> None:
    image = "docker.io/bladerunner/test-agent@" + DIGEST
    a = sigstop.ephemeral_container("sig-r01", image, ["x"], target="agent")
    assert a["targetContainerName"] == "agent"
    assert a["imagePullPolicy"] == "Never"
    sc = a["securityContext"]
    assert sc["capabilities"] == {"drop": ["ALL"]}
    assert sc["allowPrivilegeEscalation"] is False and sc["runAsNonRoot"] is True
    assert sc["seccompProfile"] == {"type": "RuntimeDefault"}
    assert "add" not in sc["capabilities"]  # no CAP_KILL under PSA restricted: same UID instead
    b = sigstop.ephemeral_container("sig-r01", image, ["x"], target=None)
    assert "targetContainerName" not in b


def test_sigstop_monitor_script_is_valid_python() -> None:
    compile(sigstop.MONITOR, "monitor", "exec")
    compile(sigstop.SIGCONT, "sigcont", "exec")


def test_sigstop_stamped_helpers() -> None:
    lines = [(5.0, "1.0 beat pid=7 sink=ok"), (6.0, "x start"), (8.0, "2.0 beat pid=7 sink=ok")]
    assert sigstop.beats(lines) == [5.0, 8.0]
    events = [
        (3.0, "p1 Unhealthy"),
        (7.0, "p1 Unhealthy"),
        (7.5, "p2 Killing"),
        (9.0, "p1 Killing"),
    ]
    assert sigstop.first_event(events, "p1", "Unhealthy", 4.0) == 7.0
    assert sigstop.first_event(events, "p1", "Killing", 4.0) == 9.0
    assert sigstop.first_event(events, "p3", "Killing", 0.0) is None


def test_sigstop_notes_answer_the_pid1_prediction() -> None:
    notes = " ".join(sigstop.NOTES)
    assert "prediction 'PID 1 does not stop': " in notes
    assert "SIGCONT" in notes and "staggered" in notes


# --- B9 freeze ------------------------------------------------------------------


def test_freeze_container_id_from_the_pod_status() -> None:
    pod = {
        "status": {"containerStatuses": [{"name": "agent", "containerID": f"containerd://{CID}"}]}
    }
    assert freeze.container_id(pod, "agent") == CID
    with pytest.raises(ValueError):
        freeze.container_id({"status": {"containerStatuses": []}}, "agent")
    bad = {"status": {"containerStatuses": [{"name": "agent", "containerID": "docker://x"}]}}
    with pytest.raises(ValueError):
        freeze.container_id(bad, "agent")


def test_freeze_cgroup_dir_from_proc_cgroup() -> None:
    rel = f"/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/cri-containerd-{CID}.scope"
    assert freeze.cgroup_dir(f"0::{rel}\n", CID) == "/sys/fs/cgroup" + rel
    with pytest.raises(ValueError):
        freeze.cgroup_dir("0::/other.scope\n", CID)
    with pytest.raises(ValueError):
        freeze.cgroup_dir(f"0::/a/../cri-containerd-{CID}.scope\n", CID)
    with pytest.raises(ValueError):
        freeze.cgroup_dir("12:freezer:/x\n", CID)


def test_freeze_node_container_only_in_br_spike() -> None:
    assert freeze.node_container("br-spike-worker") == "br-spike-worker"
    for bad in ("bladerunner-worker", "br-spike-worker;x", "kind-control-plane", ""):
        with pytest.raises(ValueError):
            freeze.node_container(bad)


def test_freeze_argv_per_method() -> None:
    d = "/sys/fs/cgroup/kubelet.slice/x.scope"
    argv, stdin = freeze.freeze_argv("cgroup_freeze", "br-spike-worker", CID, d, True)
    assert argv == ["docker", "exec", "-i", "br-spike-worker", "tee", f"{d}/cgroup.freeze"]
    assert stdin == "1\n"
    argv, stdin = freeze.freeze_argv("cgroup_freeze", "br-spike-worker", CID, d, False)
    assert stdin == "0\n"
    argv, stdin = freeze.freeze_argv("ctr_pause", "br-spike-worker", CID, d, True)
    assert argv == [
        "docker",
        "exec",
        "br-spike-worker",
        "ctr",
        "-n",
        "k8s.io",
        "tasks",
        "pause",
        CID,
    ]
    assert stdin is None
    argv, _ = freeze.freeze_argv("ctr_pause", "br-spike-worker", CID, d, False)
    assert argv[-2:] == ["resume", CID]
    with pytest.raises(ValueError):
        freeze.freeze_argv("sigstop", "br-spike-worker", CID, d, True)


def test_freeze_frozen_reads_cgroup_events() -> None:
    assert freeze.frozen("populated 1\nfrozen 1\n") is True
    assert freeze.frozen("populated 1\nfrozen 0\n") is False
    assert freeze.frozen("") is False


def test_freeze_sigcont_runs_as_the_agent_uid() -> None:
    argv = freeze.sigcont_argv("br-spike-worker", 4242)
    assert argv[:3] == ["docker", "exec", "br-spike-worker"]
    assert "--reuid=65532" in argv and "--regid=65532" in argv
    assert argv[-3:] == ["kill", "-CONT", "4242"]


def test_freeze_notes_record_the_kubelet_behaviour() -> None:
    notes = " ".join(freeze.NOTES)
    assert "kubelet with a frozen container: " in notes
    assert "StopContainer" in notes and "staggered" in notes


def test_sigstop_count_events_counts_watch_updates_after_a_time() -> None:
    events = [(1.0, "p1 Unhealthy 1"), (5.0, "p1 Unhealthy 2"), (6.0, "p1 Unhealthy 3")]
    events += [(6.5, "p2 Unhealthy 1"), (7.0, "p1 Killing 1")]
    assert sigstop.count_events(events, "p1", "Unhealthy", 2.0) == 2
    assert sigstop.count_events(events, "p1", "Killing", 0.0) == 1
    assert sigstop.count_events(events, "p3", "Killing", 0.0) == 0


def test_sigstop_event_message_of_the_first_update_after_a_time() -> None:
    events = [
        (1.0, "p1 Unhealthy 1 Liveness probe failed: old"),
        (5.0, "p1 Unhealthy 2 Liveness probe errored: timeout"),
        (6.0, "p1 Killing 1"),
    ]
    assert sigstop.event_message(events, "p1", "Unhealthy", 2.0) == (
        "Liveness probe errored: timeout"
    )
    assert sigstop.event_message(events, "p1", "Killing", 0.0) == ""
    assert sigstop.event_message(events, "p2", "Unhealthy", 0.0) is None


def test_sigstop_live_events_drop_deletions_of_old_events() -> None:
    raw = [
        (1.0, "ADDED p1 Unhealthy 1 Liveness probe failed"),
        (2.0, "DELETED p1 Killing 1 Stopping container agent"),  # an hour-old event expiring
        (3.0, "MODIFIED p1 Unhealthy 2 Liveness probe failed"),
        (4.0, "BOOKMARK"),
        (5.0, "garbage"),
    ]
    live = sigstop.live_events(raw)
    assert live == [
        (1.0, "p1 Unhealthy 1 Liveness probe failed"),
        (3.0, "p1 Unhealthy 2 Liveness probe failed"),
    ]
    assert sigstop.first_event(live, "p1", "Killing", 0.0) is None
    assert "--output-watch-events" in sigstop.EVENT_WATCH
    assert sigstop.EVENT_WATCH[-1].startswith("jsonpath={.type} {.object.involvedObject.name}")


# --- fix round 1 ------------------------------------------------------------------


def test_gitops_resume_note_makes_no_timing_claim_and_own_policy_is_labelled() -> None:
    notes = " ".join(gitops.NOTES)
    assert "at once" not in notes
    assert "not timed" in notes
    label = getattr(gitops, "LABELS", {}).get("own_policy_not_in_git", "")
    assert "not pruned by Flux" in label and "does not deny" in label


def test_gitops_staging_dir_is_removed_even_on_failure(tmp_path: Path) -> None:
    assert hasattr(gitops, "staging_copy")
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.yaml").write_text("{}", encoding="utf-8")
    seen: list[Path] = []
    with gitops.staging_copy({"b7-app": src}) as folders:
        seen.append(folders["b7-app"])
        assert (folders["b7-app"] / "a.yaml").read_text(encoding="utf-8") == "{}"
    assert not seen[0].exists() and not seen[0].parent.exists()
    with pytest.raises(RuntimeError), gitops.staging_copy({"b7-app": src}) as folders:
        seen.append(folders["b7-app"])
        raise RuntimeError("push failed")
    assert not seen[1].parent.exists()
    assert src.exists()


def test_sigstop_suspension_lost_when_the_agent_leaves_t_before_sigcont() -> None:
    assert hasattr(sigstop, "suspension_lost")
    early = sigstop.parse_monitor(
        "1.0 target pid=9 state=S pid1=0\n2.0 action\n2.0 kill sig=SIGSTOP rc=0\n"
        "2.1 state T\n40.0 state S\n95.0 end\n"
    )
    assert sigstop.suspension_lost(early, t_cont=92.0, t_restart=None) is True
    assert sigstop.suspension_lost(early, t_cont=None, t_restart=None) is True
    clean = sigstop.parse_monitor(MONITOR_LOG)  # leaves T only after the SIGCONT at 131.5
    assert sigstop.suspension_lost(clean, t_cont=131.5, t_restart=None) is False
    assert sigstop.suspension_lost(early, t_cont=92.0, t_restart=41.0) is False  # a restart
    gone = sigstop.parse_monitor(
        "1.0 target pid=9 state=S pid1=0\n2.0 action\n2.0 kill sig=SIGSTOP rc=0\n"
        "2.1 state T\n30.0 state R\n30.1 gone\n"
    )
    assert sigstop.suspension_lost(gone, t_cont=None, t_restart=None) is False  # killed
    never = sigstop.parse_monitor(
        "1.0 target pid=1 state=S pid1=1\n2.0 action\n2.0 kill sig=SIGSTOP rc=0\n"
        "3.0 state R\n9.0 end\n"
    )
    assert sigstop.suspension_lost(never, t_cont=None, t_restart=None) is False  # never stopped


def test_sigstop_beats_in_window_counts_after_the_settle_time() -> None:
    assert hasattr(sigstop, "beats_in_window")
    b = [1.0, 2.0, 3.4, 3.5, 10.0, 20.0, 20.5]
    assert sigstop.beats_in_window(b, start=2.0, end=20.0) == 3  # [3.5, 20.0]
    assert sigstop.beats_in_window(b, start=2.0, end=None) == 0


def test_sigstop_notes_state_measured_heartbeat_and_within() -> None:
    notes = " ".join(sigstop.NOTES)
    assert "beats_in_stop_window" in notes
    assert "within 0.1 s" in notes and "first 0.1 s sample" not in notes
    assert "suspension_lost" in notes


def test_freeze_lost_only_without_a_restart_and_not_frozen_at_the_end() -> None:
    assert hasattr(freeze, "freeze_lost")
    assert freeze.freeze_lost(t_frozen=1.0, t_restart=None, frozen_at_end=False) is True
    assert freeze.freeze_lost(t_frozen=1.0, t_restart=None, frozen_at_end=True) is False
    assert freeze.freeze_lost(t_frozen=1.0, t_restart=15.0, frozen_at_end=False) is False
    assert freeze.freeze_lost(t_frozen=None, t_restart=None, frozen_at_end=False) is False


def test_freeze_sigcont_check_waits_sends_and_checks_outside_the_poll() -> None:
    assert hasattr(freeze, "sigcont_check")
    now = [0.0]
    calls: list[tuple[str, float]] = []

    def clock() -> float:
        return now[0]

    def sleep(s: float) -> None:
        now[0] += s

    def send() -> int:
        calls.append(("send", now[0]))
        return 0

    def check() -> bool:
        calls.append(("check", now[0]))
        return True

    out = freeze.sigcont_check(
        due=10.0, send=send, check=check, skip=lambda: False, clock=clock, sleep=sleep
    )
    assert calls == [("send", 10.0), ("check", 12.0)]
    assert out == {"rc": 0, "still_frozen_2s_later": True, "t_sigcont": 10.0, "t_check": 12.0}
    now[0] = 0.0
    skipped = freeze.sigcont_check(
        due=10.0, send=send, check=check, skip=lambda: True, clock=clock, sleep=sleep
    )
    assert skipped is None and len(calls) == 2


def test_freeze_notes_are_literal_about_sigcont_restart_and_stop() -> None:
    notes = " ".join(freeze.NOTES)
    assert "restarted before 10 s" not in notes and "first 1 s poll" not in notes
    assert "t_sigcont_check" in notes
    assert "within the 90 s window" in notes and "never kills" not in notes
    assert "terminationGracePeriodSeconds" in notes
    assert "suspension_lost" in notes
