# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Deterministic detectors over a hunt session's evidence (TASK-026).

``verdicts`` holds what a detector says and its canonical form, ``reader`` reads the new evidence of
a session and checks its chain, and ``profile`` is the pattern of ``policies/detectors.json``.
Everything a detector reads from the suspect is hostile data: it is compared, never followed.
The legacy ``bladerunner.detectors`` package (v0.1) is a different thing and is not extended.
"""
