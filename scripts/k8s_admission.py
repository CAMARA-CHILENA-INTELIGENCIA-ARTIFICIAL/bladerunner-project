"""Check that the cluster holds the product's admission policies and bindings as rendered.

Usage::

    python scripts/k8s_admission.py RENDERED.json LIVE.json

``RENDERED.json`` is ``kubectl create --dry-run=client -o json -f <rendered manifest>``: a stream
of JSON objects, as written, without the API server's defaults. ``LIVE.json`` is ``kubectl get
validatingadmissionpolicies,validatingadmissionpolicybindings -o json`` after the apply.

Every ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding of the rendered manifest must
be in the cluster with exactly its rendered ``spec``, once the defaults the API server fills in are
added. A server-side apply keeps what other field managers added: a ``matchCondition`` (a list
merged by key), a validation, an object selector or excluded rules on a binding would narrow or
switch off a policy and survive ``apply --server-side --force-conflicts``. Anything missing,
unreadable or different is an error: the check fails closed. Standard library only.
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any

KINDS = ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding")


def _with_match_defaults(match: dict[str, Any]) -> None:
    match.setdefault("matchPolicy", "Equivalent")
    match.setdefault("namespaceSelector", {})
    match.setdefault("objectSelector", {})
    for key in ("resourceRules", "excludeResourceRules"):
        for rule in match.get(key, []):
            rule.setdefault("scope", "*")


def served_spec(doc: dict[str, Any]) -> dict[str, Any]:
    """The spec the API server stores for ``doc`` (admissionregistration.k8s.io/v1 defaults)."""
    spec = copy.deepcopy(doc["spec"])
    if doc["kind"] == "ValidatingAdmissionPolicy":
        spec.setdefault("failurePolicy", "Fail")
        if "matchConstraints" in spec:
            _with_match_defaults(spec["matchConstraints"])
    elif "matchResources" in spec:
        _with_match_defaults(spec["matchResources"])
    return dict(spec)


def _key(doc: dict[str, Any]) -> tuple[str, str]:
    return doc["kind"], doc["metadata"]["name"]


def spec_errors(rendered: list[dict[str, Any]], live: list[dict[str, Any]]) -> list[str]:
    """What differs between the rendered admission objects and those in the cluster."""
    wanted = [d for d in rendered if d.get("kind") in KINDS]
    if not wanted:
        return ["the rendered manifest has no admission policy or binding"]
    held = {_key(d): d for d in live if d.get("kind") in KINDS}
    errors = []
    for doc in wanted:
        kind, name = _key(doc)
        found = held.get((kind, name))
        if found is None:
            errors.append(f"{kind} {name} is not in the cluster")
            continue
        expected = served_spec(doc)
        if found.get("spec") != expected:
            errors.append(
                f"{kind} {name} differs from the rendered manifest: "
                f"held {json.dumps(found.get('spec'), sort_keys=True)}, "
                f"rendered {json.dumps(expected, sort_keys=True)}"
            )
    return errors


def _stream(text: str) -> list[dict[str, Any]]:
    """The objects of a JSON stream (kubectl's client dry run prints one after another)."""
    decoder = json.JSONDecoder()
    docs: list[dict[str, Any]] = []
    at = 0
    while True:
        while at < len(text) and text[at].isspace():
            at += 1
        if at == len(text):
            return docs
        doc, at = decoder.raw_decode(text, at)
        if not isinstance(doc, dict):
            raise TypeError("an object of the stream is not a JSON object")
        docs.extend(doc["items"] if doc.get("kind") == "List" else [doc])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("rendered", type=Path)
    parser.add_argument("live", type=Path)
    args = parser.parse_args(argv)
    try:
        rendered = _stream(args.rendered.read_text(encoding="utf-8"))
        live_list = json.loads(args.live.read_text(encoding="utf-8"))
        live = live_list["items"]
        if not isinstance(live, list):
            raise TypeError("items is not a list")
        errors = spec_errors(rendered, live)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        errors = [f"cannot read the admission objects: {exc!r}"]
    for error in errors:
        print(f"ADMISSION FAIL: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"admission policies OK: {sum(d.get('kind') in KINDS for d in rendered)} objects")
    return 0


if __name__ == "__main__":
    sys.exit(main())
