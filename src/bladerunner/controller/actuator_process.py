# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``bladerunner-actuator``: its own Deployment; the ``K_act`` receiver (``k8s.actuator``), with
the quarantine label test action only. The only module that builds the k8s actuator."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from bladerunner.controller.files import load_order_key
from bladerunner.controller.processes import ClientFactory, HttpRuntime, _main, in_cluster_client
from bladerunner.controller.settings import ActuatorSettings
from bladerunner.k8s.actuator import QuarantineLabelActuator
from bladerunner.k8s.actuator import make_server as actuator_server
from bladerunner.policy.capability import ACTUATOR_CLIENT_TIMEOUT_S, OrderKey


def build_actuator(
    settings: ActuatorSettings,
    *,
    env: Mapping[str, str],
    load_key: Callable[[Path], OrderKey] | None = None,
    client_factory: ClientFactory | None = None,
) -> HttpRuntime:
    """The actuator process: ``K_act`` and its ServiceAccount's client, whose timeout is shorter
    than the other processes' so that the engine can wait for an action's last call."""
    key = (load_key or load_order_key)(Path(settings.k_act_file))
    if client_factory is None:
        client = in_cluster_client(env, timeout_s=ACTUATOR_CLIENT_TIMEOUT_S)
    else:
        client = client_factory(env)
    actuator = QuarantineLabelActuator(client, key)
    return HttpRuntime(actuator_server(actuator, (settings.listen_host, settings.listen_port)))


def main(argv: Sequence[str] | None = None) -> int:
    return _main(
        argv,
        "bladerunner-actuator",
        ActuatorSettings.load,
        lambda settings: build_actuator(settings, env=os.environ),
    )
