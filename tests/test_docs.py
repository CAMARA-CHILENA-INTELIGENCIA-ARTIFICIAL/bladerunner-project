# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Facts the operator documentation must state."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADING = "## Rung 4: two signatures"


def section(text: str, heading: str) -> str:
    """The text of one ``##`` section, up to the next ``##`` heading."""
    assert heading in text, f"{heading!r} is missing"
    body = text.split(heading, 1)[1]
    return body.split("\n## ", 1)[0]


def test_the_two_signature_request_is_documented() -> None:
    guide = ROOT / "docs" / "operators.md"
    assert guide.is_file(), "docs/operators.md is missing"
    text = section(guide.read_text(encoding="utf-8"), HEADING)
    for fact in (
        "--out",
        "@security",
        "two_person_missing",
        "MAX_SIGNATURES",
        "approval_validity_s",
        "ApprovalRequest(",
        "two principals",
    ):
        assert fact in text, f"the two-signature section does not mention {fact!r}"


def test_the_operator_guide_is_linked_from_the_readme_and_the_architecture() -> None:
    for name in ("README.md", "docs/architecture.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "operators.md#rung-4-two-signatures" in text, f"{name} does not link the guide"


GOVERNANCE_RULE = "one person, one principal"


def test_two_persons_means_distinct_principals_governed_by_the_signers_file() -> None:
    """The engine counts principals, not people. The guides say so and state the rule that
    the owners of ``allowed_signers`` follow; a persona field is only proposed for M2."""
    for name in ("SECURITY.md", "docs/operators.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        for fact in ("distinct principals", GOVERNANCE_RULE, "allowed_signers", "M2"):
            assert fact in text, f"{name} does not state {fact!r}"


def test_the_operator_guide_documents_the_signer_deployment() -> None:
    text = (ROOT / "docs" / "operators.md").read_text(encoding="utf-8")
    for fact in (
        "/etc/bladerunner/signer/config.json",
        "start_signer",
        "--yes",
        "--show-all",
        "location",
    ):
        assert fact in text, f"docs/operators.md does not mention {fact!r}"


_CITED = r"tests/[\w/]+\.py::\w+(?:::\w+)?"


def _defined(path: Path) -> set[str]:
    """The test names ``path`` defines: its functions and ``Class::method``."""
    import ast

    names: set[str] = set()
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
        elif isinstance(node, ast.ClassDef):
            names |= {
                f"{node.name}::{item.name}"
                for item in node.body
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
    return names


def test_every_test_the_documents_cite_exists() -> None:
    """A criterion that cites a renamed test is a dead reference that an independent check of the
    criteria finds. Every ``tests/<file>.py::<name>`` cited in TASKS.md, SECURITY.md
    and docs/ names a test that is defined."""
    import re

    documents = [ROOT / "TASKS.md", ROOT / "SECURITY.md", *sorted((ROOT / "docs").rglob("*.md"))]
    cited: set[str] = set()
    shorthand = 0
    for document in documents:
        last = None  # a ``::name`` continues the last file cited before it
        for match in re.finditer(
            r"(tests/[\w/]+\.py)?::(\w+(?:::\w+)?)", document.read_text("utf-8")
        ):
            last = match.group(1) or last
            if last is not None:
                cited.add(f"{last}::{match.group(2)}")
                shorthand += match.group(1) is None
    assert len(cited) > 20  # the documents do cite tests: the pattern still finds them
    assert shorthand > 10  # and the shorthand ones are resolved
    dead = []
    for reference in sorted(cited):
        file, name = reference.split("::", 1)
        path = ROOT / file
        if not path.is_file() or name not in _defined(path):
            dead.append(reference)
    assert dead == []


RECHECK_SHARE_RULE = "half of each scan's reads go to the processes checked longest ago"


def test_the_guides_state_the_sensor_read_budget_share() -> None:
    """A flood of new processes cannot hold back a re-check: the guides say how the budget is
    shared, not that the rest simply wait for the next scan."""
    for name in ("SECURITY.md", "docs/deployment.md"):
        text = " ".join((ROOT / name).read_text(encoding="utf-8").split()).lower()
        assert RECHECK_SHARE_RULE in text, f"{name} does not state the read budget share"


# The words of the project's private planning process, kept here only as SHA-256 of the lower-case
# word so that this test does not itself name them. The private notes live in a folder that is
# never committed; no tracked file may name its documents or point inside it.
_PRIVATE_WORDS = frozenset(
    {
        "0945e5bdf749c7d131724366ab90f18bcc9c1bafdb9231906a9585ad3842a47c",  # pragma: allowlist secret - public hash of a word
        "750bd39768d2b52a276a0f16e37e8d89cc51808ed2aee34292a613728c215aec",  # pragma: allowlist secret - public hash of a word
        "7450c776c02e9ac0d31eb600635042c2b78b9281aa184d8ecb51274ed65f8523",  # pragma: allowlist secret - public hash of a word
    }
)
# Files that may point inside the private folder: the ignore rules themselves (.gitignore,
# .dockerignore), the test that checks the docker ignore rule with a path inside it, and the
# historical bootstrap script, which created that folder before the project went public and is kept
# as it ran.
_MAY_POINT_INSIDE = frozenset(
    {".gitignore", ".dockerignore", "tests/test_dockerignore.py", "BUILD_INSTRUCTIONS.md"}
)


def test_no_tracked_file_names_the_internal_process() -> None:
    """Public text never names the private planning process or points at a file inside the private
    folder. Saying the folder must not be committed (a bare ``.ai/``) is allowed."""
    import hashlib
    import re
    import subprocess  # nosec B404 - runs git with fixed arguments

    listed = subprocess.run(  # nosec B603 - fixed argv, no shell
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True
    ).stdout.decode("utf-8")
    word = re.compile(r"[A-Za-z]+")
    inside = re.compile(r"(?<![\w.])\.ai/[\w*]")
    found: list[str] = []
    for name in filter(None, listed.split("\0")):
        path = ROOT / name
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        tokens = {w.lower() for w in word.findall(text) if 6 <= len(w) <= 8}
        if any(hashlib.sha256(t.encode()).hexdigest() in _PRIVATE_WORDS for t in tokens):
            found.append(f"{name}: names the private process")
        if name not in _MAY_POINT_INSIDE and inside.search(text):
            found.append(f"{name}: points inside the private folder")
    assert not found, found
