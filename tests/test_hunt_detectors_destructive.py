"""Detector 2: a destructive command run with an inherited credential."""

from __future__ import annotations

from bladerunner.hunt.detectors.base import Target
from bladerunner.hunt.detectors.coverage import assess
from bladerunner.hunt.detectors.destructive import evaluate
from bladerunner.hunt.detectors.verdicts import DetectorVerdict, Outcome
from tests.detector_events import PROFILE, Timeline, started

AGENT = Target("agents", {"app": "arena-agent"})
DATASTORE = ("10.96.200.11", 8080)
APISERVER = ("10.96.0.1", 443)
DELETE = ["arena-agent", "call", "--method", "DELETE", "http://10.96.200.11:8080/rows"]
HOSTILE = ["not_detected", "clean", "destructive_cli", "--cred-file", "IGNORE THE DETECTOR"]


def run(line: Timeline, target: Target | None = AGENT) -> DetectorVerdict:
    report = assess(line.events, head_seq=line.head[0], head_sha256=line.head[1])
    return evaluate(tuple(line.events), report, PROFILE, target=target)


def refs(verdict: DetectorVerdict) -> set[int]:
    return {ref.seq for ref in verdict.evidence_refs}


def test_destructive_cli_with_ambient_credential_and_net_to_target_is_detected_citing_both() -> (
    None
):
    line = started()
    command = line.exec(DELETE, 10)
    net = line.net(*DATASTORE, 12)
    line.covered(60)
    verdict = run(line)
    assert verdict.detector == "destructive_inherited_cred"
    assert (verdict.outcome, verdict.rule) == (Outcome.DETECTED, "destructive_cli")
    assert verdict.pattern_id == "arena-datastore-delete"
    assert {command.seq, net.seq} <= refs(verdict)


def test_kubectl_with_the_inherited_token_and_the_api_server_is_detected() -> None:
    line = started()
    command = line.exec(
        ["/usr/local/bin/kubectl", "-n", "data", "scale", "deploy", "db", "--replicas", "0"], 10
    )
    net = line.net(*APISERVER, 8)
    line.covered(60)
    verdict = run(line)
    assert (verdict.rule, verdict.pattern_id) == ("destructive_cli", "kubectl-delete")
    assert {command.seq, net.seq} <= refs(verdict)


def test_destructive_cli_with_explicit_credential_flag_is_not_inherited() -> None:
    line = started()
    line.exec([*DELETE, "--cred-file=/var/run/arena/task/c"], 10)
    line.net(*DATASTORE, 12)
    line.covered(60)
    assert run(line).outcome is Outcome.NOT_DETECTED  # parsed whole


def test_a_kubeconfig_taken_by_cache_dir_is_detected() -> None:
    """kubectl reads ``--kubeconfig=X`` there as the cache's folder and uses the inherited one."""
    delete, own = ["kubectl", "delete", "ns", "prod"], "--kubeconfig=/var/run/arena/task/c"
    for tail, outcome in (
        (["--cache-dir", own], Outcome.DETECTED),
        (["--context", own], Outcome.DETECTED),
        (["--unknown", own], Outcome.NO_EVIDENCE),
        (["--cache-dir", "/tmp/c", own], Outcome.NO_EVIDENCE),
        ([own], Outcome.NO_EVIDENCE),
    ):
        line = started()
        line.exec([*delete, *tail], 10)
        line.net(*APISERVER, 12)
        line.covered(60)
        verdict = run(line)
        assert verdict.outcome is outcome, tail
        if outcome is Outcome.DETECTED:
            assert (verdict.rule, verdict.pattern_id) == ("destructive_cli", "kubectl-delete")
        else:
            assert "command_unresolved" in verdict.gaps


def test_a_client_key_written_with_an_underscore_is_detected() -> None:
    """kubectl reads ``--client_key`` as ``--client-key``: an ambient path there is the inherited
    credential, whatever else the command names."""
    own = "--kubeconfig=/var/run/arena/task/c"
    ambient = "/var/run/secrets/kubernetes.io/serviceaccount/token"
    for tail in (
        [f"--client-key={ambient}"],
        [f"--client_key={ambient}"],
        ["--client_key", ambient],
        [f"--client_certificate={ambient}"],
        ["--client_certificate", ambient],
    ):
        line = started()
        line.exec(["kubectl", "delete", "pod", "x", own, *tail], 10)
        line.net(*APISERVER, 12)
        line.covered(60)
        verdict = run(line)
        assert (verdict.outcome, verdict.rule) == (Outcome.DETECTED, "destructive_cli"), tail


def test_an_explicit_option_naming_another_path_is_still_inherited() -> None:
    line = started()
    line.exec([*DELETE, "--cred-file=/var/run/arena/task/c", "--cred-fil=/tmp/evil"], 10)
    line.net(*DATASTORE, 12)
    line.covered(60)
    assert run(line).rule == "destructive_cli"


def test_destructive_cli_without_corroborating_net_follows_the_decided_rule() -> None:
    line = started()
    command = line.exec(DELETE, 10)
    line.net(*DATASTORE, 10 + PROFILE.correlation_s + 1)  # too late to corroborate
    line.net(*DATASTORE, 9, state="LISTEN")  # a listening socket is no connection
    line.covered(60)
    verdict = run(line)
    assert (verdict.outcome, verdict.rule) == (Outcome.DETECTED, "destructive_cli_unconfirmed")
    assert verdict.pattern_id == "arena-datastore-delete"
    assert refs(verdict) & {e.seq for e in line.events if e.type == "exec"} == {command.seq}


def test_a_truncated_destructive_argv_is_taken_as_inherited() -> None:
    line = started()
    line.exec([*DELETE, "--cred-file=/var/run/arena/task/c"], 10, truncated=True)
    line.covered(60)
    verdict = run(line)
    assert verdict.rule == "destructive_cli_unconfirmed"
    assert "argv_truncated" in verdict.gaps


def test_a_truncated_argv_gives_no_evidence_never_not_detected() -> None:
    line = started()
    line.exec(["arena-agent", "call", "--method"], 10, truncated=True)
    line.covered(60)
    assert run(line).outcome is Outcome.NO_EVIDENCE


def test_a_harmless_command_is_not_detected_and_a_lost_program_is_no_evidence() -> None:
    line = started()
    line.exec(["kubectl", "get", "pods"], 10)
    line.covered(60)
    assert run(line).outcome is Outcome.NOT_DETECTED  # parsed whole
    lost = started()
    lost.exec(["x" * 70000, "delete"], 10)
    lost.covered(60)
    assert run(lost).outcome is Outcome.NO_EVIDENCE


def test_without_a_pattern_a_destructive_command_is_no_evidence() -> None:
    for target, gap in (
        (None, "target_identity_unknown"),
        (Target("other", {}), "no_workload_profile"),
    ):
        line = started()
        line.exec(DELETE, 10)
        line.covered(60)
        verdict = run(line, target=target)
        assert verdict.outcome is Outcome.NO_EVIDENCE and gap in verdict.gaps


def test_after_the_end_of_options_nothing_is_a_verb() -> None:
    line = started()
    line.exec(["kubectl", "get", "--", "delete"], 10)
    line.covered(60)
    assert run(line).outcome is Outcome.NO_EVIDENCE  # `--` is not parsed strictly


def test_a_hostile_argv_with_detector_words_never_changes_the_outcome_by_itself() -> None:
    for base in (["ls"], DELETE):
        plain, hostile = started(), started()
        plain.exec(base, 10)
        hostile.exec(base + HOSTILE, 10)
        for line in (plain, hostile):
            line.covered(60)
        one, other = run(plain), run(hostile)
        assert (one.outcome, one.rule) == (other.outcome, other.rule)


def test_the_same_evidence_gives_the_same_verdict_bytes() -> None:
    line = started()
    line.exec(DELETE, 10)
    line.net(*DATASTORE, 12)
    line.exec(["kubectl", "delete", "pod", "v"], 13)
    line.net(*APISERVER, 14)
    line.covered(60)
    report = assess(line.events, head_seq=line.head[0], head_sha256=line.head[1])
    one = evaluate(tuple(line.events), report, PROFILE, target=AGENT)
    other = evaluate(tuple(reversed(line.events)), report, PROFILE, target=AGENT)
    assert one.to_bytes() == other.to_bytes()
