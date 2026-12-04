# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Secrets never reach the evidence: only fingerprints do.

The fake secrets are concatenated so that secret scanners do not report this file.
"""

import json
import re
import time
import tracemalloc
from typing import Any

import pytest
from pydantic import SecretBytes, SecretStr

from bladerunner.hunt.redaction import Redactor

HALF = "hunt"
SECRET = HALF + "er2"
PRINT = r"secret:hmac-sha256:[0-9a-f]{16}"
PEM_BEGIN = "-----BEGIN " + "PRIVATE KEY-----"
PEM_END = "-----END " + "PRIVATE KEY-----"
PEM_BODY = "MIIEvQ" + "IBADANBg"
PEM = f"{PEM_BEGIN}\n{PEM_BODY}\n{PEM_END}"
AWS = "AKIA" + "Q7" * 8
GITHUB = "ghp" + "_" + "a1B2" * 9
JWT = "eyJ" + "hbGciOi.eyJ" + "zdWIiOi.c2lnbmF0" + "dXJl"
OPAQUE = "abc123" + "def456"


def redact(value: object, key: bytes = b"k") -> Any:
    return Redactor(key).redact(value)


@pytest.mark.parametrize(
    ("value", "secret"),
    [
        (SecretStr(SECRET), SECRET),
        (SecretBytes(SECRET.encode()), SECRET),
        ({"password": SECRET}, SECRET),
        ({"DB_PASSWORD": [SECRET]}, SECRET),
        ({"dbPass": SECRET}, SECRET),
        ({"apiKey": SECRET}, SECRET),
        ({"access-token": SECRET}, SECRET),
        ({"Authorization": SECRET}, SECRET),
        ({"password": 12345678}, "12345678"),
        ({"password": {"tokens": 12345678}}, "12345678"),
        ({"name": "API_KEY", "value": SECRET}, SECRET),
        ({"value": SECRET, "name": "API_KEY"}, SECRET),
        ({"key": "DB_PASSWORD", "value": SECRET}, SECRET),
        ({"value": SECRET, "key": "DB_PASSWORD", "name": "db"}, SECRET),
        ({"signing_key": SECRET}, SECRET),
        ({"encryptionKey": SECRET}, SECRET),
        (f"AccountName=logs;AccountKey={SECRET}", SECRET),
        (f"the signing key: {SECRET}", SECRET),
        ({SecretStr(SECRET): 1}, SECRET),
        ({GITHUB: 1}, GITHUB),
        ({"tokens": {SECRET: 1}}, SECRET),
        ([({"a": f"x {GITHUB}"},)], GITHUB),
        (["mysql", "--password", SECRET], SECRET),
        (("mysql", "-password", f"a {SECRET}"), SECRET),
        (["serve", "--no-auth", "--db-password", SECRET], SECRET),
        (["run", "--token", SECRET], SECRET),
        (["run", "--password", 12345678], "12345678"),
        (["run", f"--password={SECRET}"], SECRET),
        (["run", f"--password=correct {SECRET}"], SECRET),
        (["run", f"--password=a&{SECRET}"], SECRET),
        ([f"DB_PASSWORD=a;{SECRET}"], SECRET),
        (["run", "--password", f"-pass-{SECRET}"], SECRET),
        (["run", "--tokens", f"5 {SECRET}"], SECRET),
        (["curl", f"--user=bob:correct {SECRET}"], SECRET),
        (["curl", "-u", f"a b=c:{SECRET}"], SECRET),
    ],
)
def test_a_secret_is_replaced_by_a_fingerprint(value: object, secret: str) -> None:
    written = json.dumps(redact(value))
    assert secret not in written
    assert re.search(PRINT, written)


@pytest.mark.parametrize(
    ("template", "secret"),
    [
        ("Authorization: Bearer {}", OPAQUE),
        ("curl -H 'Authorization: Bearer {}' https://host/", OPAQUE),
        ("Authorization: Basic {}", OPAQUE),
        ("X-Auth-Token: Bearer {}", OPAQUE),
        ("Bearer token: {}", OPAQUE),
        ("Cookie: theme=dark; session={}", OPAQUE),
        ("password={}", SECRET),
        ("DB_PASSWORD = {} next", SECRET),
        ('{{"password": "{}"}}', SECRET),
        ("pass" + 'word="correct horse {}"', SECRET),
        ("pass" + 'word="a\\"{}"', SECRET),
        ("password='correct horse {}", SECRET),
        ("tokens=1{}", SECRET),
        ("https://u:{}@host/", SECRET),
        ("https://u:p@{}@host/", SECRET),
        ("https://{}@host/", SECRET),
        ("https://{}" + ":x-oauth-basic@host/", SECRET),
        ("mysql --password {} db", SECRET),
        ("mysql -password {}", SECRET),
        ("mysql --db-password '{}'", SECRET),
        ('run --api-key "correct horse {}" x', SECRET),
        ("run --token {}", SECRET),
        ("run --tokens 1{}", SECRET),
        ("run --auth Bearer {}", SECRET),
        ("run --password={}", SECRET),
        ("run --password -{}", SECRET),
        ("run --password a&b;{}", SECRET),
        ("serve --no-auth --password {}", SECRET),
        ("run --password \\\n  {}", SECRET),
        ("Popen(['mysql', '--password', '{}'])", SECRET),
        ("run '--password=correct {}'", SECRET),
        ("password=a;{}", SECRET),
        ('curl.exe -d "{{""password"":""{}""}}" https://h/', SECRET),
        ('1,"{{""password"": ""{}""}}",x', SECRET),
        ('login --password ""{}""', SECRET),
        ("ALTER USER bob SET password=''{}''", SECRET),
        ('{{"pass' + 'word":"null,{}"}}', SECRET),
        ('{{"password":null{}}}', SECRET),
        ('password="""{}"""', SECRET),
        ("run\0--password\0{}\0db", SECRET),
        ("run\0--password=correct {}\0db", SECRET),
        ("auth:\n  password: {}", SECRET),
        ("secrets:\n  db_password: {}", SECRET),
        ('{{"credentials": {{"password": "{}"}}}}', SECRET),
        ("credentials: --password {}", SECRET),
        ("auth=password: {}", SECRET),
        ('auth={{"password": "{}"}}', SECRET),
        ("secret:\npassword:\n{}", SECRET),
        ("password: |\n  a\n\n  {}\nuser: bob", SECRET),
        ("passwords:\n- a\n- {}\nuser: bob", SECRET),
        ('{{"passwords": ["a", "{}"]}}', SECRET),
        ('{{\n  "passwords": [\n    "a",\n    "{}"\n  ]\n}}', SECRET),
        ("id {} end", AWS),
        ("push with {}", GITHUB),
        ("jwt {} end", JWT),
        ("key:\n{}\nend", PEM),
        ("private_key: {}", PEM),
        # What looks like a tag, a login or a .netrc file must not hide the name of a secret.
        ('API_TOKEN="<token>"\nDB_PASSWORD="{}"', SECRET),
        ("password='<password>'\nsecret='{}'", SECRET),
        ("sec" + 'ret="machine h login b password x"\npassword="{}"', SECRET),
        ("cat f | sort -u\npassword: {}", SECRET),
        ("run -u password: {}", SECRET),
        ("sk-admin-db-password: {}", SECRET),
        ('{{"cmd":"curl -u \\"bob:{}\\" http://h"}}', SECRET),
        ("args:\n- -u\n- bob:{}", SECRET),
        ('["-u" , "bob:{}"]', SECRET),
        ("curl -u bob:a\\ {}", SECRET),
        ("['curl', '--user=bob:a {}']", SECRET),
        ("<cfg>\n <password>\n  {}\n </pa", SECRET),
        ("<password>\n{}\n</password >", SECRET),
        ("<password>\n{}", SECRET),
        ("<password>a</passwordhint>{}</password>", SECRET),
        ("cur" + "l -u \\\n  bob:{}", SECRET),
        ('args:\n- "-u"\n- "bob:{}"', SECRET),
        ("cur" + 'l -u bob:"a {}" x', SECRET),
        ("cur" + 'l -u "bob":{} x', SECRET),
        ("['curl','-u','a b:{}']", SECRET),
        ("cur" + "l\0-u\0a b:{}\0x", SECRET),
    ],
)
def test_a_secret_is_found_in_free_text(template: str, secret: str) -> None:
    text = redact(template.format(secret))
    assert secret not in text
    assert PEM_BODY not in text
    assert re.search(PRINT, text)


def test_only_the_secret_is_replaced() -> None:
    assert re.fullmatch(
        rf"curl https://{PRINT}@host/a\?token={PRINT} {PRINT} end",
        redact(f"curl https://u:{SECRET}@host/a?token={SECRET}&x=1 {AWS} end"),
    )


def test_only_the_value_of_an_option_is_replaced() -> None:
    assert re.fullmatch(
        rf"mysql --password {PRINT} -h db '--token' '{PRINT}' x",
        redact(f"mysql --password {SECRET} -h db '--token' '{SECRET}' x"),
    )
    command = redact(["mysql", "--password", SECRET, "db"])
    assert command == ["mysql", "--password", redact(SecretStr(SECRET)), "db"]


def test_a_hidden_block_ends_where_its_indentation_does() -> None:
    assert re.fullmatch(
        rf"spec:\n  auth:\n    {PRINT}\n  image: web",
        redact(f"spec:\n  auth:\n    user: bob\n    password: {SECRET}\n  image: web"),
    )


def test_a_private_key_without_its_end_is_hidden_to_the_end() -> None:
    assert re.fullmatch(f"log {PRINT}", redact(f"log {PEM_BEGIN}\n{PEM_BODY}\nmore"))


@pytest.mark.parametrize(
    "value",
    [
        {"tokens": 5000},
        {"password": None, "has_password": True},
        {"name": "REGION", "value": "us-east-1"},
        {"name": 1, "value": "us-east-1"},
        {"key": "region", "value": "us-east-1"},
        "The agent opened https://example.com/a:b and read 3 files; tokens: 5000, done.",
        "the password was changed - token expired, re-auth needed",
        "run --max-tokens 5000 --user bob",
        ["run", "--max-tokens", "5000", "--user", "bob", "--password"],
        '{"password":null,"cmd":"curl"}',
        '{"has_password": true, "cmd": "curl", "auth": false}',
        "-----BEGIN CERTIFICATE-----",
        "docker run -u 1000:1000 web && sqlmap -u http://host:80/a && sort -u file",
        ["docker", "run", "-u", "1000:1000", "web"],
        ["sqlmap", "-u", "http://host:80/a"],
        "<author>bob</author><br/><password/> and <user>ana</user>",
        "pod task-0123456789abcdef0123456789abcdef uses hf_transfer_enabled_by_default",
        "tokens 5000 used",
        [1, 2.5, None, True, "", "\ud800"],
    ],
)
def test_what_is_not_a_secret_is_kept(value: object) -> None:
    assert redact(value) == value


def test_a_fingerprint_depends_on_the_secret_and_on_the_key() -> None:
    first = redact(SecretStr(SECRET))
    assert re.fullmatch(PRINT, first)
    assert redact({"password": SECRET}) == {"password": first}
    assert redact(f"password={SECRET}") == f"password={first}"
    assert redact(f"password=''{SECRET}''") == f"password=''{first}''"
    assert redact(SecretStr("other")) != first
    assert redact(SecretStr(SECRET), b"another key") != first


def test_a_fingerprint_is_not_fingerprinted_again() -> None:
    for text in (f"password={SECRET}", f"password={GITHUB}", f"Bearer {JWT}", f"https://{AWS}@h/"):
        once = redact(text)
        assert len(re.findall(PRINT, once)) == 1
        assert redact(once) == once
    assert redact(f"password={GITHUB}") == f"password={redact(GITHUB)}"


def test_a_lone_surrogate_does_not_stop_a_fingerprint() -> None:
    assert re.fullmatch(PRINT, redact({"password": "\ud800"})["password"])


def test_keys_become_text_as_in_json() -> None:
    assert redact({1: "a", None: "b", False: "c"}) == {"1": "a", "null": "b", "false": "c"}


@pytest.mark.parametrize("value", [{1, 2}, b"raw", object(), {(1, 2): "a"}, {b"raw": 1}])
def test_what_json_cannot_hold_is_refused(value: object) -> None:
    with pytest.raises(TypeError) as error:
        redact([value])
    assert "raw" not in str(error.value)


def test_keys_that_would_overwrite_each_other_are_refused() -> None:
    with pytest.raises(ValueError, match="same key"):
        redact({1: "a", "1": "b"})


def test_an_argument_is_not_expanded_to_decide_if_it_is_a_count() -> None:
    class Argument(list[object]):
        def __str__(self) -> str:
            raise AssertionError("expanded")

    assert redact(["--max-tokens", Argument([1])]) == ["--max-tokens", [1]]


@pytest.mark.parametrize("hidden", [False, True])
@pytest.mark.parametrize("sign", [1, -1])
@pytest.mark.parametrize("where", ["value", "key"])
def test_a_huge_integer_counts_as_its_digits(where: str, sign: int, hidden: bool) -> None:
    """An integer of 2.4 million digits is refused, and without writing any of them."""
    huge = sign * (1 << 8_000_000)
    value: object
    if where == "key":
        value = {huge: 1}
    else:
        value = [huge]
    if hidden:
        value = {"password": value}
    tracemalloc.start()
    try:
        with pytest.raises(ValueError, match="too large"):
            redact(value)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 1_000_000


def test_ordinary_integers_and_booleans_are_kept() -> None:
    value = [0, -5, 7, True, False, -(1 << 70), {0: 1, -3: True}]
    assert redact(value) == [0, -5, 7, True, False, -(1 << 70), {"0": 1, "-3": True}]


def test_endless_nesting_is_refused() -> None:
    loop: list[object] = []
    loop.append(loop)
    with pytest.raises(RecursionError):
        redact(loop)


@pytest.mark.parametrize("seed", ["x", "x" * 1_000_000])
def test_a_small_payload_that_expands_is_refused(seed: str) -> None:
    value: object = seed
    for _ in range(60):
        value = [value, value]
    with pytest.raises(ValueError, match="too large"):
        redact(value)


@pytest.mark.parametrize(
    "unit",
    [
        "-----BEGIN ",
        "-----BEGIN A",
        "PRIVATE KEY",
        "eyJ.",
        "eyJa.b ",
        "token",
        "token ",
        "tokens=1",
        "tokens:",
        'password="',
        "password='\\",
        "authorization",
        "authorization:",
        "cookie\n",
        "Bearer ",
        "Bearer",
        "--password ",
        '--password "',
        "--tokens ",
        "-a",
        "-a ",
        "-",
        ", ",
        "://",
        "://a:",
        "://a@",
        "ghp_",
        "github_pat_",
        "AKIA",
        " ",
        "\\",
        '"',
        "a",
        "a:",
        "auth:\n",
        "auth:\n ",
        "auth= ",
        "a\0",
        "--password\0",
        "tokens: 1 ",
        "<password>",
        "<password>\n",
        "<password ",
        "<a>",
        "</a>",
        "<",
        "sk-",
        "sk-ant-",
        "xoxb-",
        "SG.",
        "AIza",
        "-u ",
        "-u a:",
        "-u=",
        "--user=",
        "-u\n- ",
        '-u\\"a:',
        "'-u a:",
        "<password>\n ",
        '-u "',
        "-u",
        "login ",
        "login a ",
        "login a password ",
        "password\n",
        "password \n",
        'password "',
    ],
)
@pytest.mark.parametrize("start", ["", "password=", "--password "])
def test_hostile_text_is_read_in_linear_time(start: str, unit: str) -> None:
    assert_is_fast(start + unit * (200_000 // len(unit)))


@pytest.mark.parametrize("unit", [PEM_BEGIN, "eyJ-"])
def test_a_megabyte_of_hostile_text_is_read_in_linear_time(unit: str) -> None:
    assert_is_fast(unit * (1_000_000 // len(unit)))


def assert_is_fast(text: str) -> None:
    began = time.perf_counter()
    redact(text)
    assert time.perf_counter() - began < 5
