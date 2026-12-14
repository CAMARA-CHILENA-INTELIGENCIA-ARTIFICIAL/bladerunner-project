# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""The deployment's signer configuration, loaded once when the engine and verifier process starts.

In Kubernetes it is a JSON file from an immutable ConfigMap (``bladerunner-signer-<hash>``)
mounted in the ``engine`` container at ``SIGNER_CONFIG_PATH`` (ADR-014, D8). Its only field names the
``ssh-keygen`` to use::

    {"ssh_keygen": "/usr/bin/ssh-keygen"}

The path of the file is always passed in: nothing is read from the environment. ``start_signer``
is what the process calls before it builds an ``ApprovalVerifier``: a missing or malformed file
raises ``SignerConfigError`` and the process must not start (fail closed). A binary that is named
but fails the trust check does not stop the start: every signature is then rejected with
``signer_tool_untrusted``, as ``sshsig`` documents.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from bladerunner.approval import sshsig

SIGNER_CONFIG_PATH = PurePosixPath("/etc/bladerunner/signer/config.json")
MAX_CONFIG_BYTES = 4096
_FIELDS = frozenset({"ssh_keygen"})

logger = logging.getLogger(__name__)


class SignerConfigError(ValueError):
    """The signer configuration is missing or malformed: the process must not start."""


@dataclass(frozen=True)
class SignerConfig:
    config_path: Path
    ssh_keygen: Path


def _read(path: Path) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(MAX_CONFIG_BYTES + 1)


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found: dict[str, object] = {}
    for key, value in pairs:
        if key in found:
            raise SignerConfigError(f"duplicate field {key!r}")
        found[key] = value
    return found


def load_signer_config(path: Path) -> SignerConfig:
    """Read and check the signer configuration at ``path``; raise ``SignerConfigError``."""
    try:
        data = _read(path)
    except OSError as exc:
        raise SignerConfigError(f"cannot read the signer config: {type(exc).__name__}") from None
    if len(data) > MAX_CONFIG_BYTES:
        raise SignerConfigError(f"the signer config is over {MAX_CONFIG_BYTES} bytes")
    try:
        body = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeDecodeError, ValueError) as exc:
        if isinstance(exc, SignerConfigError):
            raise
        raise SignerConfigError("the signer config is not JSON in UTF-8 without a BOM") from None
    if not isinstance(body, dict) or set(body) != _FIELDS:
        raise SignerConfigError(
            f"the signer config must be an object with exactly {sorted(_FIELDS)}"
        )
    value = body["ssh_keygen"]
    if type(value) is not str or not value or "\x00" in value or not Path(value).is_absolute():
        raise SignerConfigError("ssh_keygen must be an absolute path")
    return SignerConfig(Path(path), Path(value))


def start_signer(path: Path) -> SignerConfig:
    """What the engine and verifier process runs at startup, before any ``ApprovalVerifier``:
    load the configuration at ``path`` and configure ``sshsig`` with it. It raises
    ``SignerConfigError`` (nothing is configured) when the file is missing or malformed. The
    configuration path and the binary are logged; the session records the configuration path
    (``HuntSession(signer_config=...)``, in ``session.json``)."""
    config = load_signer_config(path)
    sshsig.configure(config.ssh_keygen)
    logger.info(
        "signer config %s: ssh-keygen %s (checked before its first use)",
        config.config_path,
        config.ssh_keygen,
    )
    return config
