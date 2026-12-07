# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Strict canonical JSON, re-exported from ``hunt.canonical``.

The implementation lives in ``hunt`` because ``HuntSession.approval_request`` builds the bytes an
operator signs and ``hunt`` must not import ``approval``. Both packages share one encoder.
"""

from __future__ import annotations

from bladerunner.hunt.canonical import MAX_SAFE_INT, CanonicalError, canonical

__all__ = ["MAX_SAFE_INT", "CanonicalError", "canonical"]
