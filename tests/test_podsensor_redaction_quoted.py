# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Shapes SECURITY.md says the pod sensor omits, which reached the node's log before (M1-D
correction 1, item 4): a header value with quotes, a URL password with an ``@`` and JSON written
inside a shell string. The made-up value is joined at run time, so no line here holds a secret."""

from __future__ import annotations

import time

import pytest

from bladerunner.podsensor import sensor

_FAKE = "fake-value-Q7w9"
LEAKED = {
    "cookie_quoted": ["curl", "-H", 'Cookie: a=b; session="' + _FAKE + '"'],
    "authorization_token_quoted": ["curl", "-H", 'Authorization: Token token="' + _FAKE + '"'],
    "digest_response": [
        "curl",
        "-H",
        'Authorization: Digest username="u", realm="r", response="' + _FAKE + '"',
    ],
    "single_quoted_header_value": ["curl", "-H", "X-Api-Key: 'a' " + _FAKE],
    "url_password_with_at": ["curl", "https://bob:p@" + _FAKE + "@host/x"],
    "url_token_with_at": ["git", "clone", "https://tok@" + _FAKE + "@host/r.git"],
    "url_user_with_at": ["curl", "https://bob@corp:p@" + _FAKE + "@host/x"],
    "json_in_shell": ["sh", "-c", 'curl -d "{\\"password\\": \\"' + _FAKE + '\\"}" h'],
    "json_in_shell_glued": ["sh", "-c", 'curl -d "{\\"api_key\\":\\"' + _FAKE + '\\"}"'],
    "json_single_escaped": ["sh", "-c", "echo '{\\'token\\': \\'" + _FAKE + "\\'}'"],
}


@pytest.mark.parametrize("name", sorted(LEAKED))
def test_the_shape_is_omitted_before_the_sensor_writes(name: str) -> None:
    out = sensor._redact(list(LEAKED[name]))
    assert _FAKE not in " ".join(out)
    assert any(sensor.OMITTED in item for item in out)


@pytest.mark.parametrize(
    "argv",
    [
        ["curl", "-H", 'Content-Type: application/json; charset="utf-8"'],
        ["curl", "https://host/a@b", "ssh://git@github.com:22/x"],
        ["sh", "-c", 'echo "{\\"name\\": \\"x\\"}"'],
    ],
)
def test_what_is_not_a_secret_is_kept(argv: list[str]) -> None:
    assert sensor._redact(list(argv)) == argv


@pytest.mark.parametrize(
    "unit", ['Cookie: "', "a://b:@", "a://b@:", 'x\\"password\\": ', "https://a@", '\\"pass:\\"']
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
