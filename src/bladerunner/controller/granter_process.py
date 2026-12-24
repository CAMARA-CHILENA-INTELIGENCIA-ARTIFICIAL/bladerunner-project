# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""``bladerunner-granter``: its own Deployment; the ``K_grant`` receiver (``k8s.granter``) and the
reaper of session bindings (``k8s.reaper``), every 15 s, with the same ServiceAccount client. The
only module that builds the granter."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from bladerunner.controller.files import load_order_key
from bladerunner.controller.processes import ClientFactory, HttpRuntime, _main, in_cluster_client
from bladerunner.controller.settings import GranterSettings, cchia_switch
from bladerunner.k8s.granter import Granter
from bladerunner.k8s.granter import make_server as granter_server
from bladerunner.k8s.reaper import Reaper
from bladerunner.policy.capability import OrderKey


@dataclass
class GranterRuntime:
    """The receiver of orders and the reaper's loop."""

    http: HttpRuntime
    reaper: Reaper

    def start(self) -> None:
        self.reaper.start()
        self.http.start()

    def stop(self) -> None:
        self.http.stop()
        self.reaper.close()


def build_granter(
    settings: GranterSettings,
    *,
    env: Mapping[str, str],
    load_key: Callable[[Path], OrderKey] | None = None,
    client_factory: ClientFactory | None = None,
) -> GranterRuntime:
    """The granter process: ``K_grant``, its ServiceAccount's client and the reaper."""
    key = (load_key or load_order_key)(Path(settings.k_grant_file))
    client = (client_factory or in_cluster_client)(env)
    granter = Granter(client, key, namespaces=settings.namespaces, cchia=cchia_switch(env))
    http = HttpRuntime(granter_server(granter, (settings.listen_host, settings.listen_port)))
    return GranterRuntime(http, Reaper(client, settings.namespaces))


def main(argv: Sequence[str] | None = None) -> int:
    return _main(
        argv,
        "bladerunner-granter",
        GranterSettings.load,
        lambda settings: build_granter(settings, env=os.environ),
    )
