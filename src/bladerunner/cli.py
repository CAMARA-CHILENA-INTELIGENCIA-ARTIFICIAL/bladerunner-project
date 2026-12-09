# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors

"""CLI de Bladerunner."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from bladerunner.actuators.log_only import LogOnlyActuator
from bladerunner.approval import sshsig
from bladerunner.approval.payload import ApprovalPayload, PayloadError, parse_payload
from bladerunner.approval.reasons import ReasonCode
from bladerunner.core.actuator import BaseActuator
from bladerunner.core.events import ActionKind
from bladerunner.core.orchestrator import Orchestrator
from bladerunner.detectors.anomaly import AnomalyDetector
from bladerunner.detectors.rule_based import RuleBasedDetector
from bladerunner.hunt.canonical import CanonicalError, canonical
from bladerunner.sensors.process_sensor import ProcessSensor

app = typer.Typer(help="Bladerunner — Open Source Agent Hunter")
console = Console()


@app.command()
def watch(
    pid: int = typer.Argument(..., help="PID del agente a vigilar"),
    agent_id: str = typer.Option("agent-1", help="Identificador lógico del agente"),
    mode: str = typer.Option("observe", help="observe (enforce is disabled)"),
    interval: float = typer.Option(1.0, help="Segundos entre muestras"),
) -> None:
    """Vigila un proceso y aplica contramedidas si se descontrola."""
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )

    if mode == "enforce":
        raise _fail("enforce is disabled until the policy-engine path exists")
    if mode != "observe":
        raise _fail(f"unknown mode {mode!r}: the only accepted mode is 'observe'")

    sensor = ProcessSensor(pid=pid, agent_id=agent_id, interval=interval)
    detectors = [RuleBasedDetector(), AnomalyDetector()]

    # No actuator touches the process: the legacy watcher only logs and alerts. KILL maps to
    # LogOnlyActuator (the observe downgrade keeps it from being reached anyway).
    actuators: dict[ActionKind, BaseActuator] = {
        ActionKind.LOG: LogOnlyActuator(),
        ActionKind.ALERT: LogOnlyActuator(),
        ActionKind.KILL: LogOnlyActuator(),
        ActionKind.ISOLATE: LogOnlyActuator(),
        ActionKind.RESTRICT: LogOnlyActuator(),
    }

    orch = Orchestrator(sensors=[sensor], detectors=detectors, actuators=actuators, mode=mode)

    console.print(f"[bold green]Bladerunner[/] vigilando PID={pid} agent={agent_id} modo={mode}")
    try:
        asyncio.run(orch.run())
    except KeyboardInterrupt:
        console.print("\n[yellow]Detenido por el usuario.[/]")


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code=1)


def _read_payload(request: Path) -> tuple[bytes, ApprovalPayload]:
    try:
        data = request.read_bytes()
    except OSError as error:
        raise _fail(f"cannot read the request: {type(error).__name__}") from None
    try:
        return data, parse_payload(data)
    except PayloadError as error:
        # BOM, CRLF, a final newline or other spacing are valid JSON that is not the canonical
        # spelling. Say so, and do not rewrite it: the bytes that are signed are the bytes read.
        try:
            same = canonical(json.loads(data.decode("utf-8-sig"))) == data
        except (ValueError, RecursionError, CanonicalError):
            same = True
        if not same:
            raise _fail("the request is not canonical: nothing was signed") from None
        raise _fail(f"the request is not a valid approval payload ({error})") from None


@app.command()
def approve(
    request: Annotated[
        Path, typer.Argument(help="Canonical approval request (the exact bytes to sign)")
    ],
    key: Annotated[Path, typer.Option("--key", help="Private key of the operator (ssh-keygen -Y)")],
    out: Annotated[Path | None, typer.Option("--out", help="Where to write the signature")] = None,
) -> None:
    """Sign an approval request exactly as it is. It never rebuilds or reformats the payload."""
    data, payload = _read_payload(request)
    target_path = out if out is not None else request.with_name(request.name + ".sig")
    if target_path.exists():
        raise _fail(f"{target_path} already exists: it is not overwritten")
    if not key.is_file():
        raise _fail("the key file was not found")
    target = payload.target
    typer.echo(f"session:  {payload.session_id}")
    typer.echo(f"proposal: {payload.proposal_id if payload.proposal_id is not None else 'none'}")
    typer.echo(f"action:   {payload.action} (rung {payload.rung})")
    if payload.skip_from_rung is not None:
        typer.echo(
            f"SKIP: from rung {payload.skip_from_rung} to rung {payload.rung}, "
            f"justification sha256={payload.justification_sha256}"
        )
    typer.echo(
        f"target:   {target.cluster}/{target.namespace}/{target.kind}/{target.name} "
        f"uid={target.uid}"
    )
    typer.echo(f"evidence: seq={payload.evidence.seq} sha256={payload.evidence.sha256}")
    typer.echo(f"valid:    {payload.issued_at} -> {payload.expires_at}")
    if payload.session_expires_at is not None:
        typer.echo(f"session expires: {payload.session_expires_at}")
    try:
        signature = sshsig.sign(data, key)
    except sshsig.SshKeygenUntrusted:
        raise _fail(
            f"{ReasonCode.SIGNER_TOOL_UNTRUSTED.value}: ssh-keygen at {sshsig.configured_path()}"
            " is missing, not trusted (POSIX: root-owned and not writable by others; Windows:"
            " under the Windows directory) or older than OpenSSH 8.2; nothing was signed"
        ) from None
    except sshsig.SshKeygenMissing:
        raise _fail("ssh-keygen was not found") from None
    except (sshsig.SshKeygenFailed, OSError) as error:
        raise _fail(f"signing failed: {type(error).__name__}") from None
    created = False
    try:
        with open(target_path, "xb") as handle:
            created = True
            handle.write(signature)
    except OSError as error:
        if created:  # the file is ours (exclusive create): a partial one is removed
            with contextlib.suppress(OSError):
                target_path.unlink()
        raise _fail(f"cannot write the signature: {type(error).__name__}") from None
    typer.echo(f"signature written to {target_path}")


if __name__ == "__main__":
    app()
