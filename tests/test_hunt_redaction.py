# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Secrets never reach the evidence: only fingerprints do.

The fake secrets are concatenated so that secret scanners do not report this file.
"""

import json
import re
import time
import tracemalloc
from collections.abc import Callable, Iterator
from datetime import date
from typing import Any

import pytest
from pydantic import SecretBytes, SecretStr

from bladerunner.hunt import redaction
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
        ("google {} end", "ya29" + ".a0Af" + OPAQUE * 4),
        ("google {} end", "1/" + "/0gAb" + OPAQUE * 4),
        ("hugging face {} end", "HF" + "_" + OPAQUE * 3),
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
        ("cur" + "l -x proxy -U bob:{}", SECRET),
        ("cur" + "l -u " + "x" * 200 + ":{}", SECRET),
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
        "pip install -U pip && psql -U bob shop && HF_HUB_ENABLE_HF_TRANSFER=1 and 11//0 or 1//0",
        "pip install -U git+https://host/a.git && pip install -U 'a @ https://host/a.whl'",
        ["pip", "install", "-U", "git+https://host/a.git"],
        "sh -ceu '" + "rm -rf /srv/data; " * 20 + "'",
        "python -u /srv/" + "data/" * 60 + "agent.py",
        "x = 1//0.123456789012345678901234567890 or 11//0123456789012345678901234567890",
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


@pytest.mark.parametrize("value", [object(), 1j, {object(): "raw"}])
def test_what_json_cannot_hold_is_refused(value: object) -> None:
    with pytest.raises(TypeError) as error:
        redact([value])
    assert "raw" not in str(error.value)


def test_keys_that_would_overwrite_each_other_are_told_apart() -> None:
    assert redact({1: "a", "1": "b"}) == {"1": "a", "1 [repeated key 1]": "b"}


def test_what_only_yaml_has_becomes_json() -> None:
    value = {(1, "a"): b"raw \xff", "day": date(2026, 1, 2), "set": {1}}
    assert redact(value) == {'[1, "a"]': "raw \udcff", "day": "2026-01-02", "set": [1]}


def test_an_integer_that_json_cannot_write_is_kept_in_hexadecimal() -> None:
    huge = -(1 << 20_000)
    assert redact({"x": huge, huge: 1}) == {"x": hex(huge), hex(huge): 1}
    assert re.fullmatch(PRINT, redact({"password": huge})["password"])


def test_an_argument_is_not_expanded_to_decide_if_it_is_a_count() -> None:
    class Argument(list[object]):
        def __str__(self) -> str:
            raise AssertionError("expanded")

    assert redact(["--max-tokens", Argument([1])]) == ["--max-tokens", [1]]


@pytest.mark.parametrize("hidden", [False, True])
@pytest.mark.parametrize("sign", [1, -1])
@pytest.mark.parametrize("where", ["value", "key"])
@pytest.mark.parametrize("limited", [True, False], ids=["input limit", "room"])
def test_a_huge_integer_counts_as_its_digits(
    where: str, sign: int, hidden: bool, limited: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An integer of 2.4 million digits is replaced by a note, without writing any of them.

    It is over the limit for an input; without that limit, it does not fit in its room.
    """
    if not limited:
        monkeypatch.setattr(redaction, "_MAX_CHARS", 10_000_000)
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
        stored = str(redact(value))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 1_000_000
    note = "input over limit" if limited else r"an integer of \d+ digits"
    assert re.search(rf"\[evidence lost: {note}", stored)


def test_ordinary_integers_and_booleans_are_kept() -> None:
    value = [0, -5, 7, True, False, -(1 << 70), {0: 1, -3: True}]
    assert redact(value) == [0, -5, 7, True, False, -(1 << 70), {"0": 1, "-3": True}]


def test_a_value_inside_itself_is_stored_once() -> None:
    loop: list[object] = ["first"]
    loop += loop, {"password": loop}, "last"
    assert redact(loop) == ["first", "[repeated]", {"password": redact_hidden(loop)}, "last"]


def redact_hidden(loop: list[object]) -> object:
    """What is stored of the same value where it must be hidden."""
    stored = redact({"password": loop})
    assert isinstance(stored, dict)
    return stored["password"]


def test_a_key_made_of_references_is_not_read_again_and_again() -> None:
    key: tuple[object, ...] = ("abc",) * 5
    for _ in range(22):
        key = (key, key)
    began = time.perf_counter()
    stored = str(redact([{key: "first"}, {key: "second", (0,): "third"}]))
    assert time.perf_counter() - began < 8
    assert all(text in stored for text in ("abc", "first", "second", "third"))


def test_a_repeated_name_still_hides_its_value() -> None:
    name = "DB_PASSWORD " + "x" * 300
    tables: list[object] = [{"name": name, "value": SECRET}, {name: SECRET, "a": 1}]
    lists: list[object] = [["--" + "password" * 40, SECRET]]
    stored = str(redact([*tables, *lists, [tables[0], ["x" * 2_000_000]], *tables, *lists]))
    assert SECRET not in stored
    option = "--" + "password" * 40
    assert SECRET not in str(redact([[option, SECRET, i] for i in range(10_000)]))
    assert SECRET not in str(redact([{"name": name, "value": SECRET} for _ in range(10_000)]))


def test_a_key_first_seen_where_it_is_hidden_is_kept_where_it_is_not() -> None:
    key = "reset via curl " + "c" * 60
    padding = "f" * 70
    payload = json.loads(
        json.dumps({"password": {key: 1}, "x": {key: 2}, "p": [{padding: 0}] * 30_000})
    )
    stored = redact(payload)
    assert isinstance(stored, dict)
    assert key in str(stored["x"])


def test_a_hidden_text_is_not_fingerprinted_again_and_again() -> None:
    text = "q" * 1_000_000
    began = time.perf_counter()
    stored = redact({"password": [text] * 30_000})
    assert time.perf_counter() - began < 12
    assert "q" * 100 not in str(stored)


def test_references_do_not_make_the_payload_larger_than_its_limit() -> None:
    stored = json.dumps(redact({"a": ["c" * 100] * 1_000_000}))
    assert len(stored) < 1.5 * redaction._MAX_SIZE


def test_a_name_after_long_indentation_still_hides_its_value() -> None:
    for spaces in (17_000, 30_000, 70_000):
        text = "a" * 40_000 + "\n" + " " * spaces + "password " + SECRET + "\n" + "b" * 1_000
        assert SECRET not in str(redact(text))


def test_only_a_payload_that_does_not_fit_has_references() -> None:
    table = {"cmd": "x" * 1_000}
    assert redact([table] * 1_000) == [table] * 1_000
    assert redact([table] * 3_000) == [table] + ["[repeated]"] * 2_999


@pytest.mark.parametrize("seed", ["x", "x" * 1_000_000])
def test_a_small_payload_that_expands_is_cut(seed: str) -> None:
    value: object = seed
    for _ in range(60):
        value = [value, value]
    stored = json.dumps(redact(value))
    assert "[repeated]" in stored
    assert len(stored) < 4 * redaction._MAX_SIZE


# What the patterns look for, repeated without ever completing a secret.
HOSTILE = [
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
    PEM_BEGIN,
    "eyJ-",
    "-u \\ ",
    "-u \\x ",
    "-u \\",
    "-u '",
    "-u,",
    "-u,a",
    "--user \\ ",
    "--user,",
    "-U,",
    "machine x login y ",
    "password ",
    "<password",
    "'",
    "ya29.",
    "1//0",
    "HF_",
]


@pytest.mark.parametrize("unit", HOSTILE)
@pytest.mark.parametrize("start", ["", "password=", "--password ", "-u "])
def test_hostile_text_is_read_in_linear_time(start: str, unit: str) -> None:
    assert_is_linear(redact, start, unit)
    began = time.perf_counter()
    redact(start + unit * (200_000 // len(unit)))
    assert time.perf_counter() - began < 5


# These are only tried at one position, never searched for.
AT_ONE_POSITION = {"_LOGIN", "_UNQUOTED", "_WORD", "_NUMBER"}


def compiled_patterns() -> Iterator[Any]:
    for name, value in vars(redaction).items():
        group = value.values() if isinstance(value, dict) else value
        for pattern in group if isinstance(value, (dict, tuple)) else [value]:
            if isinstance(pattern, re.Pattern):
                yield pytest.param(name, pattern, id=f"{name} {pattern.pattern[:12]!a}")


@pytest.mark.parametrize(("name", "pattern"), list(compiled_patterns()))
def test_every_pattern_takes_linear_time(name: str, pattern: "re.Pattern[str]") -> None:
    def read(text: str) -> None:
        if name in AT_ONE_POSITION:
            pattern.match(text)
        else:
            pattern.sub("", text)

    for unit in HOSTILE:
        assert_is_linear(read, "", unit)


def assert_is_linear(read: Callable[[str], object], start: str, unit: str) -> None:
    """Four times the text should take about four times as long, and sixteen if quadratic.

    Short times are noise, and a busy machine can slow a measurement, so it has three chances.
    """
    for _ in range(3):
        times = []
        for size in (10_000, 40_000):
            text = start + unit * (size // len(unit))
            began = time.perf_counter()
            read(text)
            times.append(time.perf_counter() - began)
        if times[1] < 0.05 or times[1] < 8 * times[0]:
            return
    pytest.fail(f"{unit!r} took {times} seconds")


@pytest.mark.parametrize("unit", ["-u,", "-u,\\\\", "password ", "a "])
def test_a_very_long_hostile_text_is_read_in_linear_time(unit: str) -> None:
    for _ in range(3):
        times = []
        for size in (1_000_000, 1_999_000):
            text = unit * (size // len(unit))
            began = time.perf_counter()
            assert "omitted" not in redact(text)
            times.append(time.perf_counter() - began)
        if times[1] < 4 * times[0]:
            return
    pytest.fail(f"{unit!r} took {times} seconds")


def test_a_long_text_without_secrets_is_kept_whole() -> None:
    text = "".join(f"{i} GET /orders/{i}\n" for i in range(70_000))
    assert 1_000_000 < len(text) < 2_000_000
    assert redact(text) == text
    assert redact({"log": [text]}) == {"log": [text]}


@pytest.mark.parametrize(
    "secret", [f"password={SECRET}", PEM, AWS, GITHUB, JWT, f"curl -u bob:{SECRET}", "a=b\0" + AWS]
)
def test_a_secret_is_found_wherever_a_long_text_is_split(secret: str) -> None:
    """The text is a run of the same secret, so that every split falls inside one."""
    for shift in range(0, len(secret) + 1, 3):
        text = "." * shift + " " + f"{secret}\n" * (300_000 // len(secret))
        stored = redact(text)
        assert "omitted" not in stored
        for part in (SECRET, PEM_BODY, AWS[4:], GITHUB[4:], JWT[8:]):
            assert part not in stored


def test_only_the_middle_of_a_text_that_is_too_long_is_lost() -> None:
    # The secrets are where the text is cut.
    secret = f" password={SECRET} "
    text = "first " + secret * 200_000 + " last"
    # Such a text is over the limit; here only the room for it is given, as a payload would.
    stored = Redactor(b"k")._redact_text(text, redaction._MAX_SIZE, False)
    assert stored.startswith("first ") and stored.endswith(" last")
    assert SECRET not in stored
    note = re.search(rf"\[evidence lost: (\d+) characters omitted, {PRINT}\]", stored)
    assert note is not None
    assert int(note[1]) == len(text) - redaction._MAX_SIZE


def test_what_is_lost_of_a_list_or_a_table_is_counted(monkeypatch: pytest.MonkeyPatch) -> None:
    # Over the limit for an input: without it, to see how the room is shared.
    monkeypatch.setattr(redaction, "_MAX_NODES", 1_000_000)
    monkeypatch.setattr(redaction, "_MAX_CHARS", 10_000_000)
    stored = redact(list(range(300_000)))
    assert stored[0] == 0 and stored[-1] == 299_999
    assert f"[evidence lost: {300_001 - len(stored)} items omitted from here on]" in stored
    stored = redact({"[evidence lost]": "forged", **{str(i): i for i in range(300_000)}})
    notes = [key for key in stored if "lost" in key]
    assert notes == ["[evidence lost]", "[evidence lost] "]
    assert stored[notes[0]] == "forged"
    assert stored[notes[1]] == f"{300_002 - len(stored)} items omitted"


@pytest.mark.parametrize("repeated", ["--" + "a" * 60_000, "a" * 60_000])
@pytest.mark.parametrize("before", ["", "-u", "x"])
def test_a_repeated_reference_is_not_read_again_and_again(repeated: str, before: str) -> None:
    """YAML aliases: a document of a few kilobytes can repeat a long text thousands of times."""
    value = [repeated, before] * 6_000
    began = time.perf_counter()
    redact(value)
    assert time.perf_counter() - began < 5


@pytest.mark.parametrize(
    "repeated",
    [[0] * 190_000, {str(i): 0 for i in range(90_000)}, set(range(190_000))],
    ids=["list", "table", "set"],
)
def test_a_repeated_list_or_table_is_not_read_again_and_again(repeated: object) -> None:
    # Compared with reading it once, on the same machine: CI runners under coverage are slow.
    began = time.perf_counter()
    redact({"a": [repeated]})
    once = time.perf_counter() - began
    began = time.perf_counter()
    stored = str(redact({"a": [repeated] * 200}))
    assert time.perf_counter() - began < 10 * once + 1
    assert "[repeated]" in stored


def test_a_secret_stays_hidden_where_a_list_is_cut() -> None:
    for size in (700_000, 700_001):
        value = ["--password", SECRET] * (size // 2) + ["x"] * (size % 2)
        assert SECRET not in str(redact(value))


@pytest.mark.parametrize(
    "secret",
    [
        ["run", "--password", SECRET],
        {"a": 1, "name": "DB_PASSWORD", "value": SECRET},
        {"password": [SECRET]},
    ],
    ids=["argument", "environment", "table"],
)
def test_a_secret_stays_hidden_where_nested_data_is_cut(
    secret: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(redaction, "_MAX_SIZE", 600)
    for before in range(250):
        for after in (0, 5, 200):
            value: object = [[]] * before + [secret] + [[]] * after
            for _ in range(32):
                value = [value]
            assert SECRET not in str(redact(value))


def test_nested_tables_do_not_measure_their_content_again_and_again() -> None:
    value: object = []
    for _ in range(7):
        value = [value] * 10
    for _ in range(31):
        value = {"a": value}
    began = time.perf_counter()
    assert "[repeated]" in str(redact(value))
    assert time.perf_counter() - began < 8


@pytest.mark.parametrize(
    "items",
    [["--" + "a" * 508], ["-u", "1" * 8190], ["-u,\\\\" * 3_000]],
    ids=["name", "user and password", "long text"],
)
@pytest.mark.parametrize("levels", [0, 33])
def test_a_repeated_text_is_not_searched_again_and_again(items: list[str], levels: int) -> None:
    value: object = items * 100
    for _ in range(2):
        value = [value] * 100
    for _ in range(levels):
        value = [value]
    began = time.perf_counter()
    assert "[repeated]" in str(redact(value))
    assert time.perf_counter() - began < 12


def test_an_indented_secret_between_two_parts_stays_hidden() -> None:
    for padding in range(60):
        line = "x" * padding + '"a": "b", ' * 6_547
        text = f'data:\n  {line}api key: XYZ\n  password="first\n{SECRET}"\n'  # pragma: allowlist secret - made-up key to be redacted
        assert SECRET not in str(redact(text))


@pytest.mark.parametrize("spaces", [0, 40_000, 90_000])
def test_spaces_before_a_name_do_not_uncover_its_block(spaces: int) -> None:
    for shift in range(0, 16_384, 4_096):
        text = "x" * 60_000 + " " * (spaces + shift) + f"password: |\n  {SECRET}\n"
        assert SECRET not in redact(text)


def test_a_secret_stays_hidden_when_its_name_is_lost() -> None:
    filler = ["x"] * 300_000
    for value in (
        [*filler, "--password", SECRET, *filler],
        {"name": "x" * 2_000_000 + "_PASSWORD", "value": SECRET},
        {"password": [SECRET * 400_000, SECRET]},
    ):
        assert SECRET not in str(redact(value))


# --- The input is measured before it is copied ---


def _row() -> dict[str, str]:
    return {"password": "xxxxx"}  # pragma: allowlist secret - dummy value, not a credential


OVER_LIMIT = r"\[evidence lost: input over limit, (\d+)\+ nodes / (\d+)\+ chars, " + PRINT + r"\]"


@pytest.mark.parametrize(
    "value",
    [
        ["a"] * 200_001,
        [_row() for _ in range(70_000)],
        {str(i): i for i in range(100_001)},
        "x" * 2_000_001,
        ["x" * 1_000_000 + "a", "x" * 1_000_000 + "b"],
        {"x" * 1_000_000 + "a": "x" * 1_000_001},
        1 << 6_700_000,
    ],
    ids=["references", "tables", "keys", "text", "texts", "key and value", "integer"],
)
def test_an_input_over_the_limit_is_replaced_by_a_note(value: object) -> None:
    note = re.fullmatch(OVER_LIMIT, redact(value))
    assert note is not None
    assert int(note[1]) > redaction._MAX_NODES or int(note[2]) > redaction._MAX_CHARS


def test_the_note_of_an_input_over_the_limit_has_the_fingerprint_of_what_was_read() -> None:
    first, second = (redact([text] * 300_000) for text in ("a", "b"))
    assert first != second
    assert redact(["a"] * 300_000) == first
    assert redact(["a"] * 300_000, key=b"other") != first
    # Only what was read counts: what comes after the limit does not change it.
    assert redact(["a"] * 300_000 + ["b"]) == first


def test_an_input_at_the_limit_is_redacted() -> None:
    assert redact(["a"] * (redaction._MAX_NODES - 1)) == ["a"] * (redaction._MAX_NODES - 1)
    text = "x" * redaction._MAX_CHARS
    # The same text is read once, however many times it appears.
    assert "input over limit" not in str(redact([text] * 3))
    assert "input over limit" in str(redact([text, text + "x"]))


def test_measuring_an_input_takes_time_that_depends_on_the_limit_not_on_the_input() -> None:
    table = {"password": "xxxxx"}  # pragma: allowlist secret - dummy value, not a credential
    small, large = [table] * 1_000_000, [table] * 20_000_000
    timings = []
    for value in (small, large):
        began = time.perf_counter()
        assert re.fullmatch(OVER_LIMIT, redact({"k": value}))
        timings.append(time.perf_counter() - began)
    assert max(timings) < 1
    assert timings[1] < 3 * timings[0] + 0.05


def test_measuring_an_input_ends_in_one_that_contains_itself() -> None:
    loop: list[object] = []
    loop += [loop] * 300_000
    assert re.fullmatch(OVER_LIMIT, redact(loop))


# --- A folded key never takes the place of another one ---

COMMAND = "rm -rf /var/lib/etcd"


def test_keys_that_are_not_text_do_not_overwrite_each_other_when_folded() -> None:
    """What ``yaml.safe_load`` makes of a document with a binary key used twice."""
    binary = b"K" * 96  # !!binary, used again with an alias
    pad = "p" * 100_000
    value = {
        "first": {binary: "a"},
        "pad": [pad] * 31,
        "second": {binary: COMMAND, "[repeated]": "benign"},
    }
    stored = redact(value)
    assert COMMAND in str(stored)
    assert stored["second"]["[repeated]"] == "benign"


def test_two_folded_keys_of_one_table_are_both_kept() -> None:
    first, second = b"A" * 96, 1 << 300
    value = {"x": {first: 1, second: 2}, "pad": ["p" * 100_000] * 31, "y": {first: 3, second: 4}}
    stored = redact(value)
    assert sorted(stored["y"].values()) == [3, 4]
    assert all(key.startswith("[repeated key ") for key in stored["y"])


class Twice(dict[str, str]):
    """A table that gives its only key twice, as a broken sensor could."""

    def items(self) -> Any:
        return [*super().items(), *super().items()]


def test_keys_that_collide_in_the_copy_leave_a_note() -> None:
    value = {"x": Twice(cmd=COMMAND), "pad": ["p" * 100_000] * 31}
    stored = redact(value)
    assert stored["x"] == {"cmd": COMMAND, "[evidence lost: key collision]": "[repeated]"}


# --- Private keys are hidden in the whole text before it is split ---


def private_key(header: str, lines: int) -> tuple[str, list[str]]:
    import base64
    import random

    rng = random.Random(lines)
    body = [base64.b64encode(rng.randbytes(48)).decode() for _ in range(lines)]
    begin, end = f"-----BEGIN {header}-----", f"-----END {header}-----"
    return "\n".join([begin, "", *body, "=AbCd", end]), body


KEYS = {
    "pgp": private_key("PGP " + "PRIVATE KEY BLOCK", 220),
    "rsa": private_key("RSA " + "PRIVATE KEY", 50),
}


def filler(size: int) -> str:
    return "log line\n" * (size // 9) + "x" * (size % 9)


def positions(key: str) -> list[int]:
    """Where an edge falls, from the start of the key: before it, in it, near its end, after it."""
    return [-50, len(key) // 2, len(key) - 1_000, len(key) + 50]


@pytest.mark.parametrize("kind", KEYS)
def test_a_private_key_is_hidden_where_the_text_is_cut_in_the_middle(kind: str) -> None:
    key, body = KEYS[kind]
    block = f"\n{key}\n"
    redactor = Redactor(b"k")
    room = 100_000
    for edge in positions(block):
        # Where the kept start ends, and where the kept end starts.
        for before, after in (
            (room // 2 - edge, 300_000),
            (300_000, room // 2 + edge - len(block)),
        ):
            text = filler(before) + block + filler(after)
            stored = redactor._redact_text(text, room, False)
            assert "characters omitted" in stored
            assert not any(line in stored for line in body)


def test_what_is_flattened_below_the_deepest_level_says_so() -> None:
    value: object = {"cmd": "x"}
    for _ in range(40):
        value = [value]
    stored = redact(value)
    for _ in range(redaction._MAX_DEPTH):
        stored = stored[0]
    assert stored == ["[flattened from depth 32]", "cmd", "x"]
    assert redact([[1, 2]]) == [[1, 2]]


def test_a_text_with_little_room_is_cut_to_a_round_size(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redaction, "_MAX_SIZE", 3_000)
    stored = redact(["start " + "x" * 5_000 + " end"])
    assert stored[0].startswith("start ") and stored[0].endswith(" end")
    assert "characters omitted" in stored[0]


# --- Untrusted-text records of the normalizer -------------------------------------------

WORDS = ("plover", "quartz", "zephyr")
FINGERPRINT = "secret:hmac-sha256:" + "0123456789abcdef"


def text_record(text: str, **changes: object) -> dict[str, object]:
    record: dict[str, object] = {
        "untrusted": True,
        "quoted": text,
        "truncated": False,
        "length": len(text),
        "fingerprint": FINGERPRINT,
    }
    return {**record, **changes}


ARGUMENTS = ["--password=plover quartz zephyr", "--user=bob:plover quartz"]


def assert_no_word(result: object) -> None:
    stored = json.dumps(result)
    assert [word for word in WORDS if word in stored] == []


@pytest.mark.parametrize("argument", ARGUMENTS)
def test_an_argument_in_a_record_is_read_as_an_argument(argument: str) -> None:
    result = redact(["prog", text_record(argument)])
    assert_no_word(result)
    assert result[1]["untrusted"] is True and result[1]["fingerprint"] == FINGERPRINT


@pytest.mark.parametrize("argument", ARGUMENTS)
def test_a_flattened_record_keeps_its_context_and_its_shape(argument: str) -> None:
    value: object = ["prog", text_record(argument)]
    for _ in range(32):
        value = [value]
    result = redact(value)
    for _ in range(31):
        result = result[0]
    assert result[0] == "[flattened from depth 32]"
    assert_no_word(result)
    assert result[2]["untrusted"] is True and result[2]["fingerprint"] == FINGERPRINT


def test_a_hidden_record_does_not_tell_the_length_of_its_secret() -> None:
    short = redact({"password": text_record("plover")})["password"]
    long = redact({"password": text_record("plover quartz zephyr " * 9, truncated=True)})[
        "password"
    ]
    assert short["length"] == long["length"] == len(short["quoted"]) == len(FINGERPRINT)
    assert short["truncated"] is False and long["truncated"] is False
    assert re.fullmatch(PRINT, short["quoted"]) and re.fullmatch(PRINT, long["quoted"])
    assert short["fingerprint"] == FINGERPRINT


@pytest.mark.parametrize(
    "changes",
    [
        {"fingerprint": "forged"},
        {"fingerprint": "secret:hmac-sha256:" + "0123456789ABCDEF"},
        {"fingerprint": FINGERPRINT + "0"},
        {"length": True},
        {"length": "6"},
        {"truncated": 0},
        {"untrusted": 1},
    ],
    ids=["forged", "upper hex", "too long", "bool length", "text length", "int truncated", "int"],
)
def test_a_look_alike_record_is_redacted_as_a_plain_table(changes: dict[str, object]) -> None:
    result = redact({"password": text_record("plover", **changes)})["password"]
    assert_no_word(result)
    # As any table under a hidden name: its numbers are hidden too, and nothing is kept as given.
    assert type(result["length"]) is str or type(result["length"]) is bool
    if changes.get("fingerprint") is not None:
        assert result["fingerprint"] != changes["fingerprint"]
