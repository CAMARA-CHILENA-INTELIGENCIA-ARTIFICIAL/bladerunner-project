# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Keys the redaction left in view (M1-D correction 1, item 4, the two additions): a word that
starts like a second known tool, a sensitive option with no value before the key's own option,
``Basic`` outside a plain header and a URL password with a single quote. The made-up value is
joined at run time, so no line here holds a secret."""

from __future__ import annotations

import json
import time

import pytest

from bladerunner.hunt.events.normalizer import normalize
from bladerunner.hunt.redaction import Redactor
from bladerunner.podsensor import sensor

_FAKE = "fake-value-Q7w9"

# A word that starts like another known tool took the first tool's flags away.
TWO_TOOLS = {
    "redis_host_named_mysql": ["redis-cli", "-h", "mysql-primary", "-a", _FAKE],
    "mysql_host_named_redis_cli": ["mysql", "-h", "redis-cli.x", "-p" + _FAKE],
    "mysql_host_redis_cli": ["mysql", "-h", "redis-cli", "-p" + _FAKE],
}
# A sensitive option with no value took the key's own option as its value.
OPTION_BEFORE = {
    "redis_no_auth_warning": ["redis-cli", "--no-auth-warning", "-a", _FAKE],
    "curl_anyauth": ["curl", "--anyauth", "-u", "user:" + _FAKE],
    "wget_auth_no_challenge": ["wget", "--auth-no-challenge", "--password", _FAKE],
}
# A single-dash sensitive option whose first two letters are a known tool's glued flag: the
# flag's rewrite must not take the option's own rule away (review of the additions).
OPTION_LIKE_A_FLAG = {
    "password_after_mysql_host": [
        "java",
        "-jar",
        "t.jar",
        "-host",
        "mysql-primary",
        "-password",
        _FAKE,
    ],
    "passphrase_after_sshpass": ["sshpass", "-p", "x", "ssh", "h", "tool", "-passphrase", _FAKE],
    "auth_token_after_redis": ["redis-cli", "-h", "h", "-auth-token", _FAKE],
    "pass_after_mysqldump": ["mysqldump", "-u", "r", "-pass", _FAKE],
}
OPTION_BEFORE.update(OPTION_LIKE_A_FLAG)
# Only in the node's log before: the controller covered these.
SENSOR_ONLY = {
    "basic_glued_to_h": ["curl", "-HAuthorization: Basic " + _FAKE],
    "basic_in_json": ["sh", "-c", 'curl -d \'{"Authorization": "Basic ' + _FAKE + "\"}' h"],
    "basic_json_item": ['{"Authorization": "Basic ' + _FAKE + '"}'],
    "url_password_single_quote": ["psql", "postgresql://app:pa'" + _FAKE + "@host/db"],
}
CONTROLS = {
    "redis_host": ["redis-cli", "-h", "db", "-a", _FAKE],
    "redis_alone": ["redis-cli", "-a", _FAKE],
    "basic_header": ["curl", "-H", "Authorization: Basic " + _FAKE],
    "password_starting_with_dash": ["wget", "--password", "-" + _FAKE],
}


def _sensor(argv: list[str]) -> list[str]:
    """The sensor's stage, from the cmdline as the kernel gives it."""
    out, _ = sensor._bounded_argv("\0".join(argv).encode() + b"\0")
    return out


def _controller(argv: list[str]) -> str:
    """The controller's stage on an exec event with ``argv``: what is stored. The fingerprint
    has the session's shape, so the redaction reads each argument through its record."""
    event = normalize(
        "pod",
        "exec",
        {"argv": argv, "pid": 9, "uid": 1},
        fingerprint=lambda t: "secret:hmac-sha256:" + "0" * 16,
    ).event
    return json.dumps(Redactor(b"k").redact(event).content)


ALL = {**TWO_TOOLS, **OPTION_BEFORE, **SENSOR_ONLY, **CONTROLS}


@pytest.mark.parametrize("name", sorted(ALL))
def test_the_key_is_omitted_in_the_nodes_log(name: str) -> None:
    out = _sensor(ALL[name])
    assert _FAKE not in " ".join(out), out
    assert any(sensor.OMITTED in item for item in out), out


@pytest.mark.parametrize("name", sorted({**TWO_TOOLS, **OPTION_BEFORE, **CONTROLS}))
def test_the_key_is_omitted_through_both_stages(name: str) -> None:
    stored = _controller(_sensor(ALL[name]))
    assert _FAKE not in stored, stored


@pytest.mark.parametrize("name", sorted({**TWO_TOOLS, **CONTROLS}))
def test_the_controller_alone_omits_the_key(name: str) -> None:
    """The controller's stage on the command as it was run, before any sensor redaction."""
    stored = _controller(list(ALL[name]))
    assert _FAKE not in stored, stored


def test_an_option_after_a_sensitive_option_keeps_its_own_rule() -> None:
    """The option that follows is not taken blindly as the value: curl's ``-u`` still keeps
    the user and omits only the password."""
    out = _sensor(["curl", "--anyauth", "-u", "user:" + _FAKE, "https://h/x"])
    assert out[3] == "user:" + sensor.OMITTED
    assert out[4] == "https://h/x"


@pytest.mark.parametrize(
    "argv",
    [
        ["redis-cli", "-h", "mysql-primary", "get", "k"],
        ["mysql", "-h", "redis-cli", "-P", "3306", "-u", "app"],
        ["curl", "-H", "Accept: basic/text", "https://h/x"],
        ["echo", "basic usage"],
    ],
)
def test_what_is_not_a_key_is_kept(argv: list[str]) -> None:
    assert _sensor(list(argv)) == argv


@pytest.mark.parametrize(
    "unit", ["-HAuthorization: ", '{"Authorization": "Basic ', "a://b:'@", "mysql-x -p"]
)
def test_the_new_shapes_stay_linear_at_the_item_cap(unit: str) -> None:
    """An item of the sensor's cap made of one shape's prefix again and again: four times the
    length costs at most about five times the time."""

    def cost(length: int) -> float:
        item = (unit * (length // len(unit) + 1))[:length]
        best = float("inf")
        for _ in range(3):
            started = time.perf_counter()
            sensor._redact([item] * 8)
            best = min(best, time.perf_counter() - started)
        return best

    small, large = cost(sensor.MAX_ARG_CHARS // 4), cost(sensor.MAX_ARG_CHARS)
    assert large < 6 * small + 0.002


def test_many_tools_in_one_command_stay_linear() -> None:
    """Every word naming a tool adds its flags once: a command made only of tool names costs
    about linear time in its length."""

    def cost(count: int) -> float:
        argv = ["mysql-a", "redis-cli-b", "sshpass-c", "mariadb-d"] * (count // 4) + ["-a", "x"]
        best = float("inf")
        for _ in range(3):
            started = time.perf_counter()
            sensor._redact(argv)
            best = min(best, time.perf_counter() - started)
        return best

    assert cost(sensor.MAX_ARGV_ITEMS) < 6 * cost(sensor.MAX_ARGV_ITEMS // 4) + 0.002
