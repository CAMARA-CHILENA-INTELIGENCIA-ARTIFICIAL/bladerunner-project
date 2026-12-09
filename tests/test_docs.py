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
