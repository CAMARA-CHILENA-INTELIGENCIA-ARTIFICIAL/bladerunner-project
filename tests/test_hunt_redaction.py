# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Secrets never reach the evidence: only fingerprints do.

The redactor reads data that the normalizer already bounded. What the normalizer would not give
is refused, never cut: the guarantees about unbounded input are tested at the normalizer, in the
last section of this file.

The fake secrets are concatenated so that secret scanners do not report this file.
"""

import hashlib
import hmac
import json
import re
import time
import tracemalloc
from collections import UserDict
from collections.abc import Callable, Iterator
from datetime import date
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pydantic import SecretBytes, SecretStr

from bladerunner.hunt import redaction
from bladerunner.hunt.events.normalizer import Limits, normalize
from bladerunner.hunt.events.schema import validate_event
from bladerunner.hunt.redaction import Redacted, Redactor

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
# A pair of surrogates, and the character that JSON writes in the same way.
SURROGATES = chr(0xD83D) + chr(0xDE00)
EMOJI = chr(0x1F600)

LIMITS = Limits()


def redact(value: object, key: bytes = b"k") -> Any:
    """What is stored of ``value``. It must not be refused."""
    result = Redactor(key).redact(value)
    assert isinstance(result, Redacted)
    assert not result.refused
    return result.content


def is_refused(value: object, key: bytes = b"k") -> bool:
    result = Redactor(key).redact(value)
    return result.refused and result.content is None


def fingerprint(text: str, key: bytes = b"k") -> str:
    """The fingerprint that the redactor writes in place of ``text``."""
    digest = hmac.new(key, text.encode(errors="surrogatepass"), hashlib.sha256).hexdigest()
    return f"secret:hmac-sha256:{digest[:16]}"


@pytest.mark.parametrize(
    ("value", "secret"),
    [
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
        ({GITHUB: 1}, GITHUB),
        ({"tokens": {SECRET: 1}}, SECRET),
        ([[{"a": f"x {GITHUB}"}]], GITHUB),
        (["mysql", "--password", SECRET], SECRET),
        (["mysql", "-password", f"a {SECRET}"], SECRET),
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
        # A typed argv: what an option hides depends on the command, its first item.
        (["mysql", f"-p{SECRET}"], SECRET),
        (["mysql", "-p", SECRET], SECRET),
        (["/usr/bin/mysqldump", "-uroot", f"-p{SECRET}", "shop"], SECRET),
        (["C:\\mysql\\bin\\mysql.exe", "-p", SECRET], SECRET),
        (["docker", "login", "-p", SECRET], SECRET),
        (["docker", "login", "-u", "bob", f"-p{SECRET}", "registry"], SECRET),
        (["curl", "-u", "u" * 300 + ":" + SECRET], SECRET),
        (["curl", "-u", "u" * 10_000 + ":" + SECRET], SECRET),
        (["curl", "-U", f"bob:{SECRET}"], SECRET),
        (["curl", "--proxy-user", f"bob:{SECRET}"], SECRET),
        (["curl", "-su", f"bob:{SECRET}"], SECRET),
        ({"args": ["-u", f"bob:{SECRET}"]}, SECRET),
        # A command behind a wrapper, or with a long path.
        (["sudo", "curl", "-U", f"bob:{SECRET}"], SECRET),
        (["sudo", "curl", "-su", f"bob:{SECRET}"], SECRET),
        (["timeout", "5", "curl", "--proxy-user", f"bob:{SECRET}"], SECRET),
        (["sudo", "mysql", f"-p{SECRET}"], SECRET),
        (["sudo", "mysql", "-p", SECRET], SECRET),
        (["env", "A=1", "docker", "login", "-p", SECRET], SECRET),
        (["/" * 300 + "usr/bin/curl", "-U", f"bob:{SECRET}"], SECRET),
        (["/" * 300 + "usr/bin/mysql", f"-p{SECRET}"], SECRET),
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
        ("cur" + "l -sSu bob:{} https://h/", SECRET),
        ("cur" + "l\0-U\0bob:{}\0x", SECRET),
        ("cur" + "l\0-x\0proxy\0--proxy-user\0bob:{}", SECRET),
        ("mysql\0-p{}\0shop", SECRET),
        ("mysql\0-p\0{}\0shop", SECRET),
        # .netrc: the account and the password of an entry, also as passwd, on one line or many.
        ("machine h login bob account {} password x", SECRET),
        ("machine h\n  login bob\n  account {}\n", SECRET),
        ("machine h login bob passwd {}", SECRET),
        ("machine h login bob password p account {}", SECRET),
        ("account {} password x", SECRET),
        ("- password {}", SECRET),
        ("args:\n  - password {}\n  - -v", SECRET),
        ('<password a="<">{}</password>', SECRET),
        ("<password a='<b>'>\n{}\n</password>", SECRET),
        # A tag right after a word is still a tag when its closing tag follows.
        ("x<password>{}</password>", SECRET),
        ("List<password>{}</password>", SECRET),
        ("a<token>{}</token>", SECRET),
        # An unbalanced quote in a tag.
        ("<password don't>{}</password>", SECRET),
        ('<password a="x>{}</password>', SECRET),
        # A command behind a wrapper.
        ("sudo\0cur" + "l\0-U\0bob:{}", SECRET),
        ("sudo\0mysql\0-p{}", SECRET),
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
    assert command == ["mysql", "--password", fingerprint(SECRET), "db"]


def test_a_typed_argv_hides_only_the_secret_of_its_command() -> None:
    printed = fingerprint(SECRET)
    assert redact(["mysql", "-uroot", f"-p{SECRET}", "-P", "3306", "shop"]) == [
        "mysql",
        "-uroot",
        f"-p{printed}",
        "-P",
        "3306",
        "shop",
    ]
    assert redact(["docker", "login", "-u", "bob", "-p", SECRET, "registry"]) == [
        "docker",
        "login",
        "-u",
        "bob",
        "-p",
        printed,
        "registry",
    ]
    login = "u" * 300 + ":" + SECRET
    assert redact(["curl", "-u", login, "https://h/"]) == [
        "curl",
        "-u",
        fingerprint(login),
        "https://h/",
    ]


def test_a_typed_argv_in_an_event_keeps_its_records() -> None:
    argv = ["mysql", f"-p{SECRET}", "-h", "db"]
    stored = stored_event(event_of({"argv": argv}, "pod", "exec"))
    quoted = [item["quoted"] for item in stored["fields"]["argv"]]
    assert quoted == ["mysql", f"-p{fingerprint(SECRET, b'session key')}", *argv[2:]]
    stored = stored_event(event_of({"argv": ["docker", "login", "-p", SECRET]}, "pod", "exec"))
    hidden = stored["fields"]["argv"][3]
    assert hidden["quoted"] == fingerprint(SECRET, b"session key")
    assert hidden["length"] == len(hidden["quoted"]) and hidden["truncated"] is False


IN_CLEAR = [
    "rsync -au host:/path dest",
    "wget -U agent",
    "wget -U 'Mozilla/5.0 (X11: Linux)' https://h/",
    "pip install -U pkg",
    "List<Token>",
    "List<Token> t;",
    "Map<String, Token> x = y;",
    "val items: List<Token> = parse(source)",
    "Map<String, List<Token>> index = build()",
]


@pytest.mark.parametrize("text", IN_CLEAR)
def test_what_only_looks_like_a_secret_is_stored_as_it_is(text: str) -> None:
    assert redact(text) == text
    assert redact(text.split(" ")) == text.split(" ")
    stored = pipeline({"cmd": text, "argv": text.split(" ")})["fields"]
    assert stored["cmd"]["quoted"] == text
    assert [item["quoted"] for item in stored["argv"]] == text.split(" ")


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
        ["docker", "run", "-p", "8080:80", "-u", "1000:1000", "web"],
        ["mysql", "-P", "3306", "-h", "db"],
        ["rsync", "-au", "-p", "host:/path", "dest"],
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
        [1, 2.5, None, True, "", chr(0xD800)],
    ],
)
def test_what_is_not_a_secret_is_kept(value: object) -> None:
    assert redact(value) == value


def test_a_fingerprint_depends_on_the_secret_and_on_the_key() -> None:
    first = fingerprint(SECRET)
    assert redact({"password": SECRET}) == {"password": first}
    assert redact(f"password={SECRET}") == f"password={first}"
    # the second quote is glued to the secret, so the value runs from it to the end
    assert redact(f"password=''{SECRET}''") == f"password=''{fingerprint(SECRET + chr(39) * 2)}"
    other = redact({"password": "other"})  # pragma: allowlist secret - dummy value
    assert other["password"] != first
    assert redact({"password": SECRET}, b"another key")["password"] != first


def test_a_fingerprint_is_not_fingerprinted_again() -> None:
    for text in (f"password={SECRET}", f"password={GITHUB}", f"Bearer {JWT}", f"https://{AWS}@h/"):
        once = redact(text)
        assert len(re.findall(PRINT, once)) == 1
        assert redact(once) == once
    assert redact(f"password={GITHUB}") == f"password={redact(GITHUB)}"


def test_a_lone_surrogate_does_not_stop_a_fingerprint() -> None:
    assert re.fullmatch(PRINT, redact({"password": chr(0xD800)})["password"])


def test_ordinary_integers_and_booleans_are_kept() -> None:
    value = [0, -5, 7, True, False, (1 << 63) - 1, -(1 << 63), {"0": 1, "-3": True}]
    assert redact(value) == value


def test_a_key_first_seen_where_it_is_hidden_is_kept_where_it_is_not() -> None:
    key = "reset via curl " + "c" * 60
    stored = redact({"password": {key: 1}, "x": {key: 2}})
    assert key not in str(stored["password"])
    assert stored["x"] == {key: 2}


def test_a_repeated_name_still_hides_its_value() -> None:
    name = "DB_PASSWORD " + "x" * 300
    option = "--" + "password" * 40
    tables: list[object] = [{"name": name, "value": SECRET}, {name: SECRET, "a": 1}]
    stored = str(redact([*tables, [option, SECRET], [tables[0]], *tables, [option, SECRET]]))
    assert SECRET not in stored
    assert SECRET not in str(redact([[option, SECRET, i] for i in range(500)]))
    assert SECRET not in str(redact([{"name": name, "value": SECRET} for _ in range(500)]))


# --- What reaches the redactor has been normalized: anything else is refused, never cut ---


class Twice(dict[str, str]):
    """A table that gives its only key twice, as a broken sensor could."""

    def items(self) -> Any:
        return [*super().items(), *super().items()]


class Argument(list[object]):
    def __str__(self) -> str:
        raise AssertionError("expanded")


class Text(str):
    def __len__(self) -> int:
        raise AssertionError("asked")


@pytest.mark.parametrize(
    "value",
    [
        object(),
        1j,
        SecretStr(SECRET),
        SecretBytes(SECRET.encode()),
        b"raw",
        date(2026, 1, 2),
        (1, "a"),
        {1},
        frozenset({"a"}),
        {1: "a"},
        {None: "b"},
        {False: "c"},
        {(1, "a"): "raw"},
        1 << 64,
        -(1 << 64),
        float("nan"),
        float("inf"),
        Twice(cmd="x"),
        UserDict(cmd="x"),
        Argument([1]),
        Text("x"),
    ],
    ids=[
        "object",
        "complex",
        "SecretStr",
        "SecretBytes",
        "bytes",
        "date",
        "tuple",
        "set",
        "frozenset",
        "int key",
        "None key",
        "bool key",
        "tuple key",
        "65-bit integer",
        "negative 65-bit integer",
        "nan",
        "infinity",
        "dict subclass",
        "mapping",
        "list subclass",
        "str subclass",
    ],
)
def test_what_the_normalizer_never_gives_is_refused(value: object) -> None:
    for payload in (value, [value], {"a": [value]}):
        assert is_refused(payload)


def test_a_refusal_carries_nothing_of_the_payload() -> None:
    result = Redactor(b"k").redact({"password": SECRET, "x": object()})
    assert result == Redacted(None, refused=True)
    assert SECRET not in repr(result)


def test_a_payload_over_the_normalized_limit_is_refused_not_cut() -> None:
    # A text is two quotes and its characters, each one byte or its escape.
    at_the_limit = "x" * (LIMITS.event - 2)
    assert redact(at_the_limit) == at_the_limit
    assert is_refused(at_the_limit + "x")
    escaped = EMOJI * ((LIMITS.event - 2) // 12)  # twelve bytes each, once escaped
    assert redact(escaped) == escaped
    assert is_refused(escaped + EMOJI)
    table = {"a": "x" * (LIMITS.event - 8)}  # {"a":"..."}
    assert redact(table) == table
    assert is_refused({"a": "x" * (LIMITS.event - 7)})
    assert is_refused(["a"] * LIMITS.event)


def test_a_payload_deeper_than_the_limit_is_refused() -> None:
    value: object = "x"
    for _ in range(redaction._MAX_DEPTH):
        value = [value]
    assert redact(value) == value
    assert is_refused([value])
    assert is_refused({"a": value})


def test_a_payload_that_contains_itself_is_refused() -> None:
    loop: list[object] = ["first"]
    loop += loop, {"password": loop}, "last"
    assert is_refused(loop)


def test_refusing_takes_time_that_depends_on_the_limit_not_on_the_input() -> None:
    table = {"password": "xxxxx"}  # pragma: allowlist secret - dummy value, not a credential
    small, large = [table] * 1_000_000, [table] * 20_000_000
    timings = []
    for value in (small, large):
        began = time.perf_counter()
        assert is_refused({"k": value})
        timings.append(time.perf_counter() - began)
    assert max(timings) < 1
    assert timings[1] < 3 * timings[0] + 0.05


@pytest.mark.parametrize("sign", [1, -1])
@pytest.mark.parametrize("where", ["value", "hidden value", "text"])
def test_a_huge_integer_is_refused_without_writing_its_digits(sign: int, where: str) -> None:
    huge = sign * (1 << 8_000_000)
    value = {"value": [huge], "hidden value": {"password": huge}, "text": ["x", huge]}[where]
    tracemalloc.start()
    try:
        refused = is_refused(value)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert refused
    assert peak < 1_000_000


def test_keys_are_never_renamed() -> None:
    """Two keys that JSON writes alike would overwrite each other: the payload is refused."""
    assert is_refused({"a" + SURROGATES: 1, "a" + EMOJI: 2})
    # In an event, the first one is kept and a note says that another one was left out.
    stored = stored_event(event_of({SURROGATES: "rm -rf /", EMOJI: "benign"}))
    assert {key: plain["quoted"] for key, plain in stored["fields"].items()} == {EMOJI: "rm -rf /"}
    assert "key_collision: fields" in stored["limits_hit"]
    table = {f"k{i}": "x" for i in range(5_000)}
    stored = json.dumps(redact({"a": table, "b": table}))
    assert "repeated" not in stored


def test_the_redactor_has_none_of_the_pieces_for_unbounded_input() -> None:
    for name in ("_fold", "_Repeated", "_Marker", "_flatten", "_share", "_Part", "_Memory"):
        assert not hasattr(redaction, name), name
    assert "repeated key" not in json.dumps(redact({"x": {"1": "a", "2": "b"}, "y": ["1", "1"]}))


def test_the_module_redact_uses_a_key_of_its_own() -> None:
    result = redaction.redact(f"password={SECRET}")
    assert isinstance(result, Redacted) and not result.refused
    assert SECRET not in result.content
    assert result.content != redact(f"password={SECRET}")
    assert redaction.redact([object()]) == Redacted(None, refused=True)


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
    "curl -U,",
    "-sSu ",
    "account ",
    "account x ",
    'passwd "',
    "- password ",
    "- - ",
    "<a '",
    '<a "',
    "<a \"'",
    "' <a ",
    '<password a="<',
    "List<Token",
    "x<password>",
    "<a '>",
    "sudo curl ",
    "api key ",
    "access ",
    "-ub",
    "-u-u",
]


@pytest.mark.parametrize("unit", HOSTILE)
@pytest.mark.parametrize("start", ["", "password=", "--password ", "-u "])
def test_hostile_text_is_read_in_linear_time(start: str, unit: str) -> None:
    assert_is_linear(redact, start, unit)
    began = time.perf_counter()
    redact(start + unit * (LIMITS.text // len(unit)))
    assert time.perf_counter() - began < 5


# These are only tried at one position, never searched for.
AT_ONE_POSITION = {"_LOGIN", "_ATTACHED_LOGIN", "_UNQUOTED", "_WORD", "_NUMBER"}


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


# The patterns that the policy engine block added, outside this module: each is matched whole.
ENGINE_PATTERNS = [
    ("bladerunner.hunt.proposals", "POLICY_VERSION"),
    ("bladerunner.hunt.proposals", "_SHA256"),
    ("bladerunner.hunt.proposals", "PROPOSAL_ID"),
    ("bladerunner.hunt.proposals", "ACTION"),
    ("bladerunner.policy.models", "_DECISION_ID"),
    ("bladerunner.policy.models", "_SHA256"),
    ("bladerunner.policy.actuators", "_DECISION_ID"),
    ("bladerunner.policy.actuators", "_DETAIL"),
    ("bladerunner.policy.loader", "_LABEL"),
    ("bladerunner.hunt.session", "_CODE"),
]


@pytest.mark.parametrize(
    ("module", "name"),
    ENGINE_PATTERNS,
    ids=[f"{m.rsplit('.', 1)[1]}.{n}" for m, n in ENGINE_PATTERNS],
)
def test_every_engine_pattern_takes_linear_time(module: str, name: str) -> None:
    import importlib

    value = getattr(importlib.import_module(module), name)
    pattern = value if isinstance(value, re.Pattern) else re.compile(value)
    for unit in HOSTILE + ["a", "0", "dc-0", "pr-", "a" * 63, "-", "_"]:
        assert_is_linear(pattern.fullmatch, "", unit)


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
def test_the_longest_hostile_text_is_read_in_linear_time(unit: str) -> None:
    for _ in range(3):
        times = []
        for size in (LIMITS.text // 2, LIMITS.text):
            text = unit * (size // len(unit))
            began = time.perf_counter()
            redact(text)
            times.append(time.perf_counter() - began)
        if times[1] < 0.05 or times[1] < 4 * times[0]:
            return
    pytest.fail(f"{unit!r} took {times} seconds")


def keyed(text: str) -> str:
    return fingerprint(text, b"session key")


# The units that took longest per character, on the same machine, when this test was written.
WORST = ["-u,", "-u,\\\\", "password ", "a ", "-u \\ ", "--password\0", "<password>\n ", "a:"]


@pytest.mark.parametrize("unit", WORST)
def test_the_worst_normalized_event_is_redacted_in_under_a_second(unit: str) -> None:
    payload = {f"k{i}": unit * (LIMITS.text // len(unit)) for i in range(8)}
    event = normalize("agent", "stdout", payload, fingerprint=keyed).event
    assert len(json.dumps(event)) > LIMITS.event * 0.9
    began = time.perf_counter()
    result = Redactor(b"session key").redact(event)
    assert time.perf_counter() - began < 1
    assert not result.refused


def test_a_long_text_without_secrets_is_kept_whole() -> None:
    text = "".join(f"{i} GET /orders/{i}\n" for i in range(10_000))
    assert LIMITS.text < len(text) and len(json.dumps({"log": [text]})) < LIMITS.event
    assert redact(text) == text
    assert redact({"log": [text]}) == {"log": [text]}


@pytest.mark.parametrize(
    "secret", [f"password={SECRET}", PEM, AWS, GITHUB, JWT, f"curl -u bob:{SECRET}", "a=b\0" + AWS]
)
def test_a_secret_is_found_anywhere_in_a_long_text(secret: str) -> None:
    """The text is a run of the same secret: there are no parts, and no edges between them."""
    for shift in range(0, len(secret) + 1, 3):
        text = "." * shift + " " + f"{secret}\n" * (LIMITS.text // len(secret))
        stored = redact(text)
        for part in (SECRET, PEM_BODY, AWS[4:], GITHUB[4:], JWT[8:]):
            assert part not in stored


def test_an_indented_secret_in_a_long_line_stays_hidden() -> None:
    for padding in range(0, 60, 7):
        line = "x" * padding + '"a": "b", ' * 6_547
        text = f'data:\n  {line}api key: XYZ\n  password="first\n{SECRET}"\n'  # pragma: allowlist secret - made-up key to be redacted
        assert SECRET not in str(redact(text))


def test_a_name_after_long_indentation_still_hides_its_value() -> None:
    for spaces in (17_000, 30_000, 70_000):
        text = "a" * 40_000 + "\n" + " " * spaces + "password " + SECRET + "\n" + "b" * 1_000
        assert SECRET not in str(redact(text))


@pytest.mark.parametrize("spaces", [0, 40_000, 90_000])
def test_spaces_before_a_name_do_not_uncover_its_block(spaces: int) -> None:
    for shift in range(0, 16_384, 4_096):
        text = "x" * 60_000 + " " * (spaces + shift) + f"password: |\n  {SECRET}\n"
        assert SECRET not in redact(text)


def test_a_secret_stays_hidden_at_the_end_of_a_long_list() -> None:
    for size in (20_000, 20_001):
        value = ["--password", SECRET] * (size // 2) + ["x"] * (size % 2)
        assert SECRET not in str(redact(value))


def test_a_secret_stays_hidden_however_deep_it_is() -> None:
    for secret in (
        ["run", "--password", SECRET],
        {"a": 1, "name": "DB_PASSWORD", "value": SECRET},
        {"password": [SECRET]},
    ):
        value: object = secret
        for _ in range(redaction._MAX_DEPTH - 2):
            value = [value]
        assert SECRET not in str(redact(value))


# --- Private keys are hidden in the whole text ---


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


@pytest.mark.parametrize("kind", KEYS)
def test_a_private_key_is_hidden_wherever_it_is_in_a_long_text(kind: str) -> None:
    key, body = KEYS[kind]
    block = f"\n{key}\n"
    for before in (0, 1, 30_000, LIMITS.text - len(block)):
        text = filler(before) + block + filler(LIMITS.text - before)
        stored = redact(text)
        assert not any(line in stored for line in body)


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
def test_a_deep_record_keeps_its_context_and_its_shape(argument: str) -> None:
    value: object = ["prog", text_record(argument)]
    for _ in range(redaction._MAX_DEPTH - 2):  # the record is the deepest level
        value = [value]
    result = redact(value)
    for _ in range(redaction._MAX_DEPTH - 2):
        result = result[0]
    assert_no_word(result)
    assert result[1]["untrusted"] is True and result[1]["fingerprint"] == FINGERPRINT


def test_a_hidden_record_does_not_tell_the_length_of_its_secret() -> None:
    short = redact({"password": text_record("plover")})["password"]
    long = redact({"password": text_record("plover quartz zephyr " * 9, truncated=True)})[
        "password"
    ]
    assert short["length"] == long["length"] == len(short["quoted"]) == len(FINGERPRINT)
    # Only whether the normalizer cut it is kept: the length stays hidden.
    assert short["truncated"] is False and long["truncated"] is True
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
    # As any table under a hidden name: even its keys are hidden, and nothing is kept as given.
    assert type(result) is dict and "quoted" not in result and "length" not in result
    assert [value for value in result.values() if value == changes.get("fingerprint")] == []


@pytest.mark.parametrize("where", ["name", "key"])
def test_a_value_is_hidden_when_its_name_was_cut(where: str) -> None:
    """The normalizer kept only the start of the name: what it was is unknown, so it is hidden."""
    cut = text_record("name x" * 20, truncated=True, length=100_000)
    stored = redact({where: cut, "value": text_record(SECRET)})
    assert SECRET not in json.dumps(stored)
    # The name keeps its record; only the word at its cut is hidden.
    assert stored[where] == {**cut, "quoted": "name x" * 19 + "name " + fingerprint("x")}


# Each unit is a secret that redaction makes longer: six characters become forty.
GROWING = "pwd=x "


def grown(units: int, pad: int) -> str:
    """A text that redaction turns into ``pad + 40 * units`` characters."""
    return "a" * (pad - 1) + " " + GROWING * units


def test_a_record_that_redaction_makes_too_long_is_cut_after_redaction() -> None:
    units = LIMITS.text // 40
    pad = LIMITS.text - 40 * units
    fits = grown(units, pad)
    kept = redact(["run", text_record(fits)])[1]
    assert len(kept["quoted"]) == LIMITS.text and kept["truncated"] is False
    for extra, kept_length in ((1, LIMITS.text), (20, LIMITS.text - 16)):
        too_long = grown(units, pad + extra)
        whole = redact(["run", too_long])[1]
        cut = redact(["run", text_record(too_long)])[1]
        assert cut == {**text_record(too_long), "quoted": whole[:kept_length], "truncated": True}
        # Never half a fingerprint: the one that does not fit is left out whole.
        assert re.fullmatch(rf"a* (pwd={PRINT} )*(pwd={PRINT}|pwd=)", cut["quoted"])


def event_of(payload: dict[str, object], source: str = "agent", type: str = "stdout") -> Any:
    event = normalize(source, type, payload, fingerprint=keyed).event
    assert validate_event(event) == []
    return event


def stored_event(event: object) -> Any:
    result = Redactor(b"session key").redact(event)
    assert not result.refused
    assert validate_event(result.content) == []
    return result.content


def test_a_redacted_event_still_validates_at_its_caps() -> None:
    units = LIMITS.text // 40
    near = [grown(units, LIMITS.text - 40 * units + extra) for extra in (0, 1)]
    stored_event(event_of({"argv": near}, "pod", "exec"))
    stored_event(event_of({"text": near[1]}, "pod", "text"))
    stored_event(event_of({f"k{i}": GROWING * (LIMITS.text // 6) for i in range(5)}))


def test_a_note_that_redaction_makes_too_long_keeps_its_kind() -> None:
    value: object = object()
    for _ in range(14):
        value = {"pwd=x": value}
    event = event_of({"pwd=x": value})
    long_note = next(note for note in event["limits_hit"] if note.startswith("unsupported_type: "))
    assert len(redact(long_note)) > 256
    stored = stored_event(event)
    assert f"unsupported_type: {keyed(long_note)}" in stored["limits_hit"]


def test_an_event_that_cannot_stay_valid_is_refused() -> None:
    # A source that looks like a token: its fingerprint is longer than a source can be.
    source = "sk" + "-ant-" + "a" * 12
    event = event_of({"a": 1}, source=source)
    assert Redactor(b"session key").redact(event) == Redacted(None, refused=True)


def test_a_source_or_type_that_looks_like_a_token_is_pinned() -> None:
    """A source is refused, as its fingerprint is longer than 32; a type has room for it."""
    token = "sk" + "-ant-" + "a" * 12
    assert Redactor(b"session key").redact(event_of({"a": 1}, source=token)).refused
    stored = stored_event(event_of({"a": 1}, type=token))
    assert stored["type"] == keyed(token)


class Changing(Redactor):
    """Changes the payload while it is read, as another thread could."""

    def __init__(self, payload: dict[str, object]) -> None:
        super().__init__(b"k")
        self._payload = payload

    def _redact_text(self, text: str, is_argument: bool) -> str:
        self._payload[f"new {len(self._payload)}"] = 1
        return super()._redact_text(text, is_argument)


def test_a_payload_that_changes_while_it_is_read_is_refused() -> None:
    payload: dict[str, object] = {"a": "x", "b": "y"}
    assert Changing(payload).redact(payload) == Redacted(None, refused=True)


SENSITIVE_UNITS = st.sampled_from(
    [GROWING, "-u a:b ", "password: x\n", "--password\0x\0", "token=1 ", "a=b ", "x"]
)


@settings(
    max_examples=10,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
@given(
    units=st.lists(SENSITIVE_UNITS, min_size=1, max_size=4),
    fields=st.integers(min_value=1, max_value=5),
    slack=st.integers(min_value=0, max_value=64),
)
def test_a_redacted_event_near_its_limits_always_validates(
    units: list[str], fields: int, slack: int
) -> None:
    unit = "".join(units)
    text = unit * ((LIMITS.text - slack) // len(unit))
    for pair in (("agent", "stdout"), ("pod", "text"), ("pod", "exec")):
        payload: dict[str, object]
        if pair == ("pod", "exec"):
            payload = {"argv": [text] * fields, "exe": text}
        elif pair == ("pod", "text"):
            payload = {"text": text}
        else:
            payload = {f"k{i}": text for i in range(fields)}
        stored_event(event_of(payload, *pair))


# --- What the normalizer guarantees in place of folding, flattening and sharing room ---
#
# Each test below replaces one or more tests of M1-A that the redactor passed by folding repeated
# references, flattening deep data or sharing room. The input is hostile, it goes through the
# normalizer, and what is stored is the redaction of its event.


def pipeline(payload: object) -> Any:
    return stored_event(normalize("agent", "stdout", payload, fingerprint=keyed).event)


def test_references_that_expand_a_payload_are_cut_by_the_normalizer() -> None:
    """Replaces: a value inside itself, a small payload that expands, references that make the
    payload larger than its limit, a repeated list, table or text read again and again, nested
    tables measured again and again, and a key made of references."""
    for seed in ("x", "x" * 1_000_000):
        value: object = seed
        for _ in range(60):
            value = [value, value]
        loop: list[object] = ["first"]
        loop += loop, {"password": loop}, "last"
        began = time.perf_counter()
        for payload in ({"a": value}, {"a": loop}, {"a": [{"c": ["x" * 60_000] * 6_000}]}):
            stored = pipeline(payload)
            assert len(json.dumps(stored)) <= 2 * LIMITS.event
            assert stored["limits_hit"]
        assert time.perf_counter() - began < 5


def test_repeated_names_still_hide_their_values_after_the_normalizer() -> None:
    """Replaces: a repeated name still hides its value, and a secret stays hidden where a list,
    a table or nested data is cut."""
    name = "DB_PASSWORD " + "x" * 300
    option = "--" + "password" * 40
    payload = {
        "env": [{"name": name, "value": SECRET}] * 10_000,
        "argv": [option, SECRET] * 700_000,
        "nested": [[[["--password", SECRET]]]] * 3_000,
    }
    stored = json.dumps(pipeline(payload))
    assert SECRET not in stored
    assert "items:" in stored or "event_size:" in stored or "nodes:" in stored


def test_a_value_stays_hidden_when_the_normalizer_cuts_its_name() -> None:
    """Replaces: a secret stays hidden when its name is lost."""
    payload = {"env": [{"name": "x" * 2_000_000 + "_PASSWORD", "value": SECRET}]}
    stored = pipeline(payload)
    assert SECRET not in json.dumps(stored)
    assert stored["fields"]["env"][0]["name"]["truncated"] is True


def test_deep_data_is_cut_by_the_normalizer_never_flattened() -> None:
    """Replaces: what is flattened below the deepest level says so, a flattened record keeps its
    context and its shape, and a secret stays hidden where nested data is cut."""
    value: object = ["run", "--password", SECRET]
    for _ in range(40):
        value = [value]
    stored = pipeline({"cmd": value})
    assert SECRET not in json.dumps(stored)
    assert any(note.startswith("depth: ") for note in stored["limits_hit"])
    assert "flattened" not in json.dumps(stored)


def test_keys_that_are_not_text_are_dropped_by_the_normalizer() -> None:
    """Replaces: keys become text as in JSON, keys that would overwrite each other are told apart,
    keys that are not text do not overwrite each other when folded, two folded keys of one table
    are both kept, and keys that collide in the copy leave a note."""
    binary = b"K" * 96
    payload = {
        "first": {binary: "a", 1: "b", (0,): "c", None: "d"},
        "second": {binary: "rm -rf /var/lib/etcd", "[repeated]": "benign"},
        "twice": Twice(cmd="rm -rf /var/lib/etcd"),
    }
    stored = pipeline(payload)
    assert stored["fields"]["first"] == {}
    assert stored["fields"]["second"]["[repeated]"]["quoted"] == "benign"
    assert stored["fields"]["twice"] is None
    assert any(note.startswith("non_str_key: ") for note in stored["limits_hit"])
    assert any(note.startswith("unsupported_type: ") for note in stored["limits_hit"])
    assert "repeated key" not in json.dumps(stored)


def test_what_only_yaml_has_is_a_note_of_the_normalizer() -> None:
    """Replaces: what only YAML has becomes JSON, an integer that JSON cannot write is kept in
    hexadecimal, a huge integer counts as its digits, and an argument is not expanded to decide if
    it is a count."""
    payload = {
        "bytes": b"raw",
        "day": date(2026, 1, 2),
        "set": {1},
        "huge": -(1 << 20_000),
        "argument": ["--max-tokens", Argument([1])],
        "cmd": "ls",
    }
    stored = pipeline(payload)
    assert stored["fields"]["cmd"]["quoted"] == "ls"
    for name in ("bytes", "day", "set", "huge"):
        assert stored["fields"][name] is None
    assert stored["fields"]["argument"][1] is None


def test_the_normalizer_keeps_the_start_of_a_text_that_is_too_long() -> None:
    """Replaces: only the middle of a text that is too long is lost, a text with little room is
    cut to a round size, what is lost of a list or a table is counted, and a private key is hidden
    where the text is cut in the middle."""
    key, body = KEYS["rsa"]
    text = f"start password={SECRET} " + filler(2_000_000) + key
    stored = pipeline({"log": text, "rows": list(range(300_000))})
    record = stored["fields"]["log"]
    assert record["truncated"] is True and record["length"] == len(text)
    assert record["quoted"].startswith("start ")
    assert SECRET not in record["quoted"]
    assert not any(line in json.dumps(stored) for line in body)
    assert any(note.startswith("items: ") for note in stored["limits_hit"])


# --- A secret that the normalizer cuts at the end of a text is hidden whole ---

CUT_SECRETS = {
    "github": (
        "ghp"
        + "_"
        + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2H1g0"  # pragma: allowlist secret - made-up token
    ),
    "aws": "AKIA" + "BCDEFGHIJKLMNOPQ",
    "jwt": "eyJ" + "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2lnbmF0dXJl",
    "url": "https://admin:" + "hunter2secret@host/",
    "anthropic": "sk" + "-ant-api03-" + "Qw7Er" * 8,
}


def fragments(secret: str) -> set[str]:
    """Every piece of four characters of ``secret`` that a fingerprint does not hold anyway."""
    pieces = {secret[i : i + 4] for i in range(len(secret) - 3)}
    return {piece for piece in pieces if piece not in "secret:hmac-sha256:"}


def cut_text(secret: str, kept: int) -> str:
    """A text that the normalizer cuts after ``kept`` characters of ``secret``."""
    return "a" * (LIMITS.text - kept - 1) + " " + secret


@pytest.mark.parametrize("name", CUT_SECRETS)
def test_a_secret_cut_by_the_normalizer_is_hidden_whole(name: str) -> None:
    secret = CUT_SECRETS[name]
    for kept in (1, len(secret) // 2, len(secret) - 1):
        stored = pipeline({"t": cut_text(secret, kept)})
        record = stored["fields"]["t"]
        assert record["truncated"] is True
        written = json.dumps(stored)
        assert [piece for piece in fragments(secret) if piece in written] == []
        assert record["quoted"].startswith("a" * 100)


@pytest.mark.parametrize("quote", ["'", '"'])
def test_a_quoted_value_cut_inside_leaves_no_prefix(quote: str) -> None:
    """A quoted value may hold spaces: once the normalizer's cut takes its closing quote, the cut
    hides from its opening quote, not from the last space only."""
    secret = "pa" + "ss=" + quote + "plover quartz zephyr walrus" + quote
    stored = pipeline({"t": cut_text(secret, len("pass=") + len("plover quartz ze") + 1)})
    record = stored["fields"]["t"]
    assert record["truncated"] is True
    written = json.dumps(stored)
    assert "plover" not in written and "quartz" not in written
    assert record["quoted"].startswith("a" * 100)


@pytest.mark.parametrize("key", ["password", "PASSWORD", "DB_PASSWORD", "api_key", "token"])
@pytest.mark.parametrize("sep", [": ", ":"])
@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("value", ["hunter2", "correct horse battery"])
@pytest.mark.parametrize("closed", [True, False])
def test_a_quoted_colon_value_is_omitted_whole(
    key: str, sep: str, quote: str, value: str, closed: bool
) -> None:
    """The controller's twin of the sensor's rule: a quoted value after ``NAME:``, with spaces or
    not, closed or open to the text's end, keeps none of its words, as text and as an argument."""
    item = key + sep + quote + value + (quote if closed else "")
    for stored in (pipeline({"t": item}), redact(["run", text_record(item)])):
        written = json.dumps(stored)
        assert [word for word in value.split() if word in written] == []


@pytest.mark.parametrize(
    "item",
    [
        "KEY_PATH=x SSH_" + "KEY='C:\\' TO" + "KEN='plover'",
        "SSH_" + "KEY='C:\\keys\\' ; DB_PASS" + "WORD='plover quartz'",
        "pa" + "ss='C:\\' token: 'plover quartz'",
        "pa" + 'ss="abc"plover quartz',
        "pa" + "ss='it\\'s plover quartz'",
        "pass" + "word: 'a\\' plover quartz'",
        "pa" + "ss='a\\' plover quartz' after",
        "PASS" + "WORD='hunter2'&&TO" + "KEN=' plover quartz'",
        "pa" + "ss='x'&&to" + 'ken="users\' plover quartz"',
    ],
)
def test_a_quoted_value_ending_in_a_backslash_does_not_swallow_the_next_value(item: str) -> None:
    """The controller's twin, uncut and with the normalizer's cut inside the last value."""
    for stored in (
        pipeline({"t": item}),
        redact(["run", text_record(item)]),
        pipeline({"t": cut_text(item, len(item) - 3)}),
    ):
        written = json.dumps(stored)
        assert "plover" not in written and "quartz" not in written


@pytest.mark.parametrize(
    "item", ["pa" + "ss='hunter2':plover", "pass" + 'word: "abc":plover']
)
def test_a_colon_glued_after_a_close_does_not_end_the_value(item: str) -> None:
    """The controller's twin: ``:`` is not a shell operator, so a quote glued to ``:`` and more
    text does not close the value."""
    for stored in (pipeline({"t": item}), redact(["run", text_record(item)])):
        written = json.dumps(stored)
        assert "plover" not in written


@pytest.mark.parametrize(
    "item",
    [
        "pass" + "word = plover",
        "pass" + "word =plover",
        "pass" + "word= 'plover quartz'",
        "pa" + "ss ='plover quartz'",
        "api" + "_key = 'plover quartz'",
        "TO" + 'KEN\t=\t"plover quartz"',
    ],
)
def test_spaces_around_the_equals_sign_do_not_reveal_the_value(item: str) -> None:
    """The controller's twin: spaces or tabs around ``=`` do not reveal the value."""
    for stored in (pipeline({"t": item}), redact(["run", text_record(item)])):
        written = json.dumps(stored)
        assert "plover" not in written and "quartz" not in written


@pytest.mark.parametrize(
    "head", ["pass" + "word: {q}", "pa" + "ss={q}", "{{{q}pass" + "word{q}: {q}"]
)
@pytest.mark.parametrize("quote", ["'", '"'])
def test_an_escaped_quote_does_not_end_a_quoted_secret(head: str, quote: str) -> None:
    """The controller's twin: an escaped quote inside a quoted value does not end it, uncut and
    at a cut."""
    inner = " plover quartz zephyr walrus" if quote == '"' else "s plover quartz zephyr walrus"
    item = head.format(q=quote) + "a\\" + quote + inner + quote
    for stored in (
        pipeline({"t": item}),
        redact(["run", text_record(item)]),
        pipeline({"t": cut_text(item, len(item) - 8)}),
    ):
        written = json.dumps(stored)
        assert "plover" not in written and "quartz" not in written


@pytest.mark.parametrize(("stray", "quote"), [("it's ", "'"), ('say "hi ', '"')])
def test_a_stray_quote_before_the_value_does_not_reveal_a_cut_quoted_value(
    stray: str, quote: str
) -> None:
    secret = stray + "pa" + "ss=" + quote + "plover quartz zephyr walrus" + quote
    kept = len(stray) + len("pass=") + len("plover quartz ze") + 1
    stored = pipeline({"t": cut_text(secret, kept)})
    written = json.dumps(stored)
    assert "plover" not in written and "quartz" not in written


def test_only_the_word_at_the_cut_is_hidden() -> None:
    stored = pipeline({"t": " " * (LIMITS.text - 100) + "z" * 200})
    assert re.fullmatch(" " * (LIMITS.text - 100) + PRINT, stored["fields"]["t"]["quoted"])
    # A cut after a space leaves nothing to hide.
    text = "abc " * (LIMITS.text // 4 + 10)
    assert pipeline({"t": text})["fields"]["t"]["quoted"] == text[: LIMITS.text]
    # A whole text is never touched at its end.
    assert redact(["run", text_record("x" * 600)])[1]["quoted"] == "x" * 600


def test_the_word_at_the_cut_is_hidden_whole_however_long() -> None:
    stored = pipeline({"t": "first " + "y" * (LIMITS.text + 1_000)})
    assert re.fullmatch(f"first {PRINT}", stored["fields"]["t"]["quoted"])


def test_a_token_far_inside_the_word_at_the_cut_is_hidden() -> None:
    token = CUT_SECRETS["github"]
    word = "Q" * 100 + token + "R" * 490 + "S" * 1_000
    stored = pipeline({"t": "a" * (LIMITS.text - 1_000 - 1) + " " + word})
    written = json.dumps(stored)
    assert [piece for piece in fragments(token) if piece in written] == []
    assert "QQQQ" not in written and "RRRR" not in written


def test_a_long_token_that_the_normalizer_cuts_is_hidden() -> None:
    claims = "eyJ" + "zdWIiOiJhZG1pbiIsInJvbGVzIjpb" * 40
    jwt = "eyJ" + "hbGciOiJIUzI1NiJ9." + claims + ".c2lnbmF0dXJl"
    assert len(jwt) > 1_000
    stored = pipeline({"t": "a" * (LIMITS.text - 700 - 1) + " " + jwt})
    written = json.dumps(stored)
    assert "eyJhbGci" not in written and "zdWIiOiJ" not in written


def test_a_cut_text_without_any_space_is_hidden_whole() -> None:
    stored = pipeline({"t": "z" * (LIMITS.text + 5)})
    record = stored["fields"]["t"]
    assert re.fullmatch(PRINT, record["quoted"])
    assert record["truncated"] is True and record["length"] == LIMITS.text + 5
    assert "text_truncated: fields['t']" in stored["limits_hit"]


# --- A key that the normalizer cuts in a note never shows a secret ---


def test_a_cut_key_in_a_note_is_hidden() -> None:
    token = CUT_SECRETS["github"]
    stored = pipeline({token: "A" * 70_000, "B" + token: (1,)})
    notes = " ".join(stored["limits_hit"])
    assert [piece for piece in fragments(token) if piece in notes] == []
    assert all(
        re.fullmatch(rf"[a-z_]+: fields\['{PRINT}'\]", note) for note in stored["limits_hit"]
    )


def test_a_key_that_the_note_path_cuts_is_hidden() -> None:
    # Four keys of 30 characters leave room for only a part of the last one in the path.
    token = CUT_SECRETS["github"]
    value: object = {token: (1,)}
    for i in range(4):
        value = {str(i) * 30: value}
    stored = pipeline({"x": value})
    (note,) = stored["limits_hit"]
    assert note.startswith("unsupported_type: fields['x']['" + "3" * 30 + "']")
    assert [piece for piece in fragments(token) if piece in note] == []
    assert re.search(rf"\['{PRINT}'\]$", note)


# --- final fix wave: attached logins, capitalized pairs, key kinds, and commands ------------------


@pytest.mark.parametrize(
    "value",
    [
        ["curl", f"-ubob:{SECRET}", "https://x"],
        ["curl", f"-sSubob:{SECRET}"],
        ["curl", f"-Ubob:{SECRET}"],
        ["sudo", "curl", f"-ubob:{SECRET}"],
        f"curl\0-ubob:{SECRET}\0https://x",
        f"sudo\0curl\0-ubob:{SECRET}",
    ],
)
def test_an_attached_curl_login_in_arguments_hides_user_and_password(value: object) -> None:
    stored = redact(value)
    items = stored if isinstance(stored, list) else stored.split("\0")
    (login,) = [item for item in items if item.startswith("-") and "secret:" in item]
    assert SECRET not in login and "bob" not in login
    assert re.fullmatch(rf"-[sSuU]+{PRINT}", login)


def test_an_attached_login_needs_curl_and_a_colon() -> None:
    assert redact(["rsync", "-aubob:x"]) == ["rsync", "-aubob:x"]
    assert redact(["curl", "-u", "-v"]) == ["curl", "-u", "-v"]


@pytest.mark.parametrize(
    "value",
    [
        [{"Name": "DB_PASSWORD", "Value": SECRET}],
        [{"Key": "github_token", "Value": SECRET}],
        [{"NAME": "API_KEY", "VALUE": SECRET}],
    ],
)
def test_capitalized_name_and_value_pairs_hide_the_value(value: object) -> None:
    assert SECRET not in json.dumps(redact(value))


@pytest.mark.parametrize(
    "value",
    [{"api key " + SECRET: 1}, f"api key {SECRET}", f"access key {SECRET}\nnext line"],
)
def test_a_name_of_two_words_at_the_start_hides_its_value(value: object) -> None:
    assert SECRET not in json.dumps(redact(value))


def test_mysql_p_never_takes_an_option_as_its_value() -> None:
    assert redact(["mysql", "-p", "-h", "dbhost"]) == ["mysql", "-p", "-h", "dbhost"]
    assert redact("mysql\0-p\0-h\0dbhost") == "mysql\0-p\0-h\0dbhost"


@pytest.mark.parametrize(
    "value",
    [
        ["wget", "https://x/curl", "-U", "agent:1"],
        ["docker", "run", "-v", "/data:/var/lib/mysql", "-p", "8080:80"],
        ["run", "--name=curl", "-U", "agent:1"],
        ["run", "-curl", "-U", "agent:1"],
    ],
)
def test_an_item_with_a_colon_an_equals_sign_or_a_dash_is_not_a_command(value: object) -> None:
    assert redact(value) == value


def test_a_windows_path_is_still_a_command() -> None:
    stored = redact(["C:\\tools\\curl.exe", "-U", f"bob:{SECRET}"])
    assert SECRET not in json.dumps(stored)
