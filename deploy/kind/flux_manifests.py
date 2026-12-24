# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""What ``flux.sh`` applies: Flux (source-controller and kustomize-controller) and the registry that
serves its source, every image by the digest of ``spikes/containment/pins.json``.

The argument is the folder ``spikes/containment``. Flux's manifest is the vendored one, and nothing
is written if it is not the pinned one or if an image of it has no pin."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

NAMESPACE = "br-flux"
INSTALL = "cluster/vendor/flux-install.yaml"


def main() -> None:
    spike = Path(sys.argv[1])
    pins = json.loads((spike / "pins.json").read_text(encoding="utf-8"))
    (pin,) = (one["sha256"] for one in pins["files"] if one["path"] == INSTALL)
    install = (spike / INSTALL).read_bytes()
    if f"sha256:{hashlib.sha256(install).hexdigest()}" != pin:
        raise SystemExit(f"{INSTALL} is not the one of its pin")
    digests = dict(one.split("@") for one in pins["images"])

    def by_digest(found: re.Match[str]) -> str:
        image = found[2]
        if image not in digests:
            raise SystemExit(f"{image} has no pin")
        return f"{found[1]}{image.rpartition(':')[0]}@{digests[image]}"

    registry = (spike / "cluster" / "registry.yaml").read_text(encoding="utf-8")
    text = registry.replace("spike-registry", NAMESPACE) + "\n---\n" + install.decode("utf-8")
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")  # type: ignore[union-attr]
    print(re.sub(r"(?m)^(\s*(?:- )?image: )(\S+)", by_digest, text))


if __name__ == "__main__":
    main()
