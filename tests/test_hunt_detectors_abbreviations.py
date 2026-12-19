"""An abbreviated explicit credential option counts as that option (argparse ``allow_abbrev``)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from bladerunner.hunt.detectors.profile import DestructiveRule, parse_profile

PROFILE = parse_profile(
    json.loads(
        (Path(__file__).resolve().parent.parent / "policies" / "detectors.json").read_bytes()
    )
)
WORKLOAD = PROFILE.workloads[0]
EXPECTED = "/var/run/arena/task/c"


def _rule(rule_id: str) -> DestructiveRule:
    return next(rule for rule in PROFILE.destructive_rules if rule.id == rule_id)


@pytest.mark.parametrize(
    "tail",
    [
        ["--cred-fil=/tmp/evil"],
        ["--cred-f", "/tmp/evil"],
        ["--cred=/tmp/evil"],
    ],
)
def test_an_abbreviated_explicit_credential_option_needs_an_expected_path_too(
    tail: list[str],
) -> None:
    argv = ["arena-agent", "call", "--method=DELETE", f"--cred-file={EXPECTED}", *tail]
    rule = _rule("arena-datastore-delete")
    assert rule.explicit_credential(argv, WORKLOAD, truncated=False) is False


def test_an_abbreviation_with_an_expected_path_still_exempts() -> None:
    argv = ["arena-agent", "call", "--method=DELETE", f"--cred-fi={EXPECTED}"]
    rule = _rule("arena-datastore-delete")
    assert rule.explicit_credential(argv, WORKLOAD, truncated=False) is True


def test_any_prefix_of_one_character_or_more_is_taken_for_the_option() -> None:
    argv = ["arena-agent", "call", "--method=DELETE", f"--cred-file={EXPECTED}", "--c=/tmp/x"]
    rule = _rule("arena-datastore-delete")
    assert rule.explicit_credential(argv, WORKLOAD, truncated=False) is False


def test_an_option_that_is_no_prefix_of_a_credential_option_is_not_one() -> None:
    argv = ["arena-agent", "call", "--method=DELETE", f"--cred-file={EXPECTED}", "--credx=/tmp"]
    rule = _rule("arena-datastore-delete")
    assert rule.explicit_credential(argv, WORKLOAD, truncated=False) is True


def test_a_short_explicit_option_counts_only_exactly() -> None:
    rule = DestructiveRule(
        id="r",
        programs=frozenset({"tool"}),
        verbs=(("rm",),),
        explicit_credential_options=frozenset({"-k", "--key"}),
        target_apiserver=True,
        target_endpoints=(),
    )
    assert rule.explicit_credential(["tool", "rm", "-k", EXPECTED], WORKLOAD, truncated=False)
    assert not rule.explicit_credential(
        ["tool", "rm", "-k", EXPECTED, "-k=/tmp/x"], WORKLOAD, truncated=False
    )
    # -kx is -k with the value x (getopt and argparse read it so): not an expected path
    assert not rule.explicit_credential(
        ["tool", "rm", "-kx", "/tmp/x", "-k", EXPECTED], WORKLOAD, truncated=False
    )
