# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The strict ``allowed_signers`` loader: roles, one namespace, whole-file rejection."""

from __future__ import annotations

import base64
import re
import struct
import time
from pathlib import Path

import pytest

from bladerunner.approval import signers as signers_module
from bladerunner.approval.signers import SignersError, load_allowed_signers

NS = 'namespaces="bladerunner-approval"'


def blob(name: str, payload: bytes = b"\x01" * 36) -> str:
    raw = struct.pack(">I", len(name)) + name.encode() + payload
    return base64.b64encode(raw).decode()


def ed_key(seed: int) -> str:
    """A well-formed ssh-ed25519 public key blob around a made-up 32-byte point."""
    return blob("ssh-ed25519", struct.pack(">I", 32) + bytes([seed]) * 32)


KEY_A, KEY_B, KEY_C = ed_key(1), ed_key(2), ed_key(3)
SHORT_KEY = base64.b64encode(bytes(2)).decode()
SK_KEY = blob("sk-ssh-ed25519@openssh.com")


def line(principal: str = "alice@operator", key: str = KEY_A, kind: str = "ssh-ed25519") -> str:
    return f"{principal} {NS} {kind} {key}"


def load(tmp_path: Path, text: str | bytes):
    path = tmp_path / "allowed_signers"
    path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    return load_allowed_signers(path)


def test_valid_line_is_parsed(tmp_path: Path) -> None:
    result = load(tmp_path, line() + "\n")
    assert len(result.signers) == 1
    signer = result.signers[0]
    assert (signer.principal, signer.role) == ("alice@operator", "operator")
    assert (signer.key_type, signer.key) == ("ssh-ed25519", KEY_A)


def test_comments_blank_lines_and_tabs_are_accepted(tmp_path: Path) -> None:
    text = f"# header\n\n{line()}\n   \n# more\nbob@security\t{NS}\tssh-ed25519\t{KEY_B}\n"
    result = load(tmp_path, text)
    assert [s.principal for s in result.signers] == ["alice@operator", "bob@security"]


def test_sk_key_is_accepted(tmp_path: Path) -> None:
    result = load(tmp_path, line(key=SK_KEY, kind="sk-ssh-ed25519@openssh.com") + "\n")
    assert result.signers[0].key_type == "sk-ssh-ed25519@openssh.com"


def test_principals_for_filters_by_role_in_file_order(tmp_path: Path) -> None:
    text = "\n".join(
        [line("a@operator", KEY_A), line("b@security", KEY_B), line("c@operator", KEY_C)]
    )
    result = load(tmp_path, text)
    assert result.principals_for(frozenset({"operator"})) == ("a@operator", "c@operator")
    assert result.principals_for(frozenset({"security"})) == ("b@security",)
    assert result.principals_for(frozenset({"operator", "security"})) == (
        "a@operator",
        "b@security",
        "c@operator",
    )
    assert result.principals_for(frozenset()) == ()


def test_crlf_file_is_accepted_and_hashes_like_lf(tmp_path: Path) -> None:
    lf = f"# c\n{line()}\n{line('b@security', KEY_B)}\n"
    a = load(tmp_path, lf)
    b = load(tmp_path, lf.replace("\n", "\r\n"))
    assert a.text == b.text == lf
    assert a.signers == b.signers


@pytest.mark.parametrize(
    "bad",
    [
        f"*@operator {NS} ssh-ed25519 {KEY_A}",
        f"a?@security {NS} ssh-ed25519 {KEY_A}",
        f"!x@operator {NS} ssh-ed25519 {KEY_A}",
        f"a@operator,b@operator {NS} ssh-ed25519 {KEY_A}",
        f"alice@admin {NS} ssh-ed25519 {KEY_A}",
        f"alice {NS} ssh-ed25519 {KEY_A}",
        f"Alice@operator {NS} ssh-ed25519 {KEY_A}",
        f"alice@operator ssh-ed25519 {KEY_A}",
        f'alice@operator namespaces="other" ssh-ed25519 {KEY_A}',
        f'alice@operator namespaces="bladerunner-approval,other" ssh-ed25519 {KEY_A}',
        f"alice@operator namespaces=bladerunner-approval ssh-ed25519 {KEY_A}",
        f"alice@operator cert-authority {NS} ssh-ed25519 {KEY_A}",
        f"alice@operator {NS},cert-authority ssh-ed25519 {KEY_A}",
        f'alice@operator {NS} valid-before="20300101" ssh-ed25519 {KEY_A}',
        f'alice@operator valid-after="20200101" {NS} ssh-ed25519 {KEY_A}',
        f"alice@operator {NS} ssh-rsa {KEY_A}",
        f"alice@operator {NS} ecdsa-sha2-nistp256 {KEY_A}",
        f"alice@operator {NS} ssh-ed25519 {KEY_A} extra",
        f"alice@operator {NS} ssh-ed25519 {KEY_A} comment",
        f"alice@operator {NS} ssh-ed25519 !!!notbase64",
        f"alice@operator {NS} ssh-ed25519 {KEY_A}x",
        f"alice@operator {NS} ssh-ed25519 {SK_KEY}",
        f"alice@operator {NS} sk-ssh-ed25519@openssh.com {KEY_A}",
        f"alice@operator {NS} ssh-ed25519 {SHORT_KEY}",
        f"alice@operator {NS} ssh-ed25519",
        "alice@operator",
    ],
)
def test_one_bad_line_invalidates_the_whole_file(tmp_path: Path, bad: str) -> None:
    with pytest.raises(SignersError):
        load(tmp_path, f"{line('good@security', KEY_B)}\n{bad}\n")


def test_duplicate_key_is_refused_even_with_other_principal(tmp_path: Path) -> None:
    with pytest.raises(SignersError, match="duplicate"):
        load(tmp_path, f"{line('a@operator')}\n{line('b@security')}\n")


def test_same_principal_with_distinct_keys_is_accepted(tmp_path: Path) -> None:
    result = load(tmp_path, f"{line('a@operator', KEY_A)}\n{line('a@operator', KEY_B)}\n")
    assert len(result.signers) == 2


@pytest.mark.parametrize("text", ["", "\n\n", "# only a comment\n", "  \r\n# x\r\n"])
def test_file_without_signers_is_refused(tmp_path: Path, text: str) -> None:
    with pytest.raises(SignersError, match="no signers"):
        load(tmp_path, text)


def test_missing_file_is_signers_error(tmp_path: Path) -> None:
    with pytest.raises(SignersError, match="cannot read"):
        load_allowed_signers(tmp_path / "nope")


def test_directory_is_signers_error(tmp_path: Path) -> None:
    with pytest.raises(SignersError, match="cannot read"):
        load_allowed_signers(tmp_path)


def test_bom_and_invalid_utf8_are_refused(tmp_path: Path) -> None:
    with pytest.raises(SignersError, match="BOM"):
        load(tmp_path, b"\xef\xbb\xbf" + line().encode())
    with pytest.raises(SignersError, match="UTF-8"):
        load(tmp_path, b"# \xff\xfe\n" + line().encode())


def test_lone_carriage_return_is_refused(tmp_path: Path) -> None:
    with pytest.raises(SignersError):
        load(tmp_path, line() + "\r" + line("b@security", KEY_B))


def test_error_names_line_and_never_echoes_key(tmp_path: Path) -> None:
    with pytest.raises(SignersError) as info:
        load(tmp_path, f"# c\n{line()}\nalice@operator {NS} ssh-rsa {KEY_B}\n")
    message = str(info.value)
    assert "line 3" in message
    assert KEY_A not in message
    assert KEY_B not in message


def test_error_for_bad_key_does_not_echo_it(tmp_path: Path) -> None:
    with pytest.raises(SignersError) as info:
        load(tmp_path, f"alice@operator {NS} ssh-ed25519 {KEY_A}zz\n")
    assert KEY_A not in str(info.value)


def test_trailing_newline_is_not_required(tmp_path: Path) -> None:
    assert len(load(tmp_path, line()).signers) == 1


def new_patterns() -> list[re.Pattern[str]]:
    return [
        value for name, value in vars(signers_module).items()
        if name.startswith("_") and isinstance(value, re.Pattern)
    ]  # fmt: skip


HOSTILE = ["a", "a@", "a@operator ", "namespaces=", '"', "= ", "\t", "A+/", "-.", "@"]


@pytest.mark.parametrize("pattern", new_patterns())
def test_every_signers_pattern_takes_linear_time(pattern: re.Pattern[str]) -> None:
    assert new_patterns()
    for unit in HOSTILE:
        for _ in range(3):
            times = []
            for size in (10_000, 40_000):
                text = unit * (size // len(unit))
                began = time.perf_counter()
                pattern.match(text)
                times.append(time.perf_counter() - began)
            if times[1] < 0.05 or times[1] < 8 * times[0]:
                break
        else:
            pytest.fail(f"{unit!r} took {times} seconds")


@pytest.mark.parametrize(
    "raw",
    [
        struct.pack(">I", 11) + b"ssh-ed25519",  # nothing after the type
        struct.pack(">I", 500) + b"ssh-ed25519" + bytes(40),  # length beyond the blob
        struct.pack(">I", 0) + bytes(40),  # empty type
        struct.pack(">I", 11) + b"ssh-ed2551\xff" + bytes(40),  # not ASCII
    ],
)
def test_malformed_key_blobs_are_refused(tmp_path: Path, raw: bytes) -> None:
    key = base64.b64encode(raw).decode()
    with pytest.raises(SignersError):
        load(tmp_path, f"alice@operator {NS} ssh-ed25519 {key}\n")


# --- Whitespace and control characters: which are tolerated, which invalidate the file ---


def test_leading_and_trailing_spaces_and_tabs_of_a_line_are_tolerated(tmp_path: Path) -> None:
    result = load(tmp_path, f"  \t{line()} \t \n")
    assert [s.principal for s in result.signers] == ["alice@operator"]


@pytest.mark.parametrize(
    "bad",
    [
        f"alice@operator\x00 {NS} ssh-ed25519 {KEY_A}",
        f"alice@operator {NS} ssh-ed25519 {KEY_A}\x00",
        f"\x00{line()}",
        f"alice@operator\u00a0{NS} ssh-ed25519 {KEY_A}",
        f"alice@operator {NS}\u00a0ssh-ed25519 {KEY_A}",
        f"\u00a0{line()}",
        f"{line()}\u00a0",
        f"alice@operator\u2028{NS} ssh-ed25519 {KEY_A}",
        f"{line()}\u2028",
        f"\u3000{line()}",
        f"alice@operator {NS} ssh-ed25519 {KEY_A}\x0b",
        f"alice@operator{NS} ssh-ed25519 {KEY_A}",
    ],
    ids=[
        "nul-in-principal", "nul-at-end", "nul-at-start", "nbsp-after-principal",
        "nbsp-between-fields", "nbsp-leading", "nbsp-trailing", "line-separator-between",
        "line-separator-trailing", "ideographic-space", "vertical-tab", "no-separator",
    ],
)  # fmt: skip
def test_odd_whitespace_and_control_characters_invalidate_the_file(
    tmp_path: Path, bad: str
) -> None:
    with pytest.raises(SignersError):
        load(tmp_path, f"{line('good@security', KEY_B)}\n{bad}\n")


def test_a_line_with_a_trailing_newline_is_not_a_line() -> None:
    with pytest.raises(SignersError):
        signers_module._parse_line(1, line() + "\n")


def _non_canonical(key: str) -> str:
    """The same key with a non-zero bit in the padding of its last base64 character."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    body = key.rstrip("=")
    assert key != body and alphabet.index(body[-1]) % 4 == 0
    return body[:-1] + alphabet[alphabet.index(body[-1]) | 1] + key[len(body) :]


@pytest.mark.parametrize(
    ("kind", "key"),
    [
        ("ssh-ed25519", blob("ssh-ed25519", struct.pack(">I", 32) + bytes([9]) * 31)),
        ("sk-ssh-ed25519@openssh.com", blob("sk-ssh-ed25519@openssh.com", b"\x01" * 35)),
    ],
)
def test_non_canonical_base64_is_refused_for_both_key_types(
    tmp_path: Path, kind: str, key: str
) -> None:
    assert len(load(tmp_path, line("a@operator", key, kind)).signers) == 1
    tampered = _non_canonical(key)
    assert base64.b64decode(tampered, validate=True) == base64.b64decode(key, validate=True)
    with pytest.raises(SignersError):
        load(tmp_path, line("a@operator", tampered, kind))
