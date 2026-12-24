# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Static AST checks: only the policy engine can reach an actuator (§7.4 bis).

Every ``.py`` under ``src/bladerunner`` and ``examples`` is parsed (never
imported). Each check is a small pure function over ``(relative path, source)``
that returns the offending call sites, so the probe tests can feed it a
violating module and prove the check is not vacuous.

The checks are syntactic, and these evade them (``SECURITY.md`` lists them too):
``importlib.import_module``, ``__import__``, ``getattr`` with a computed name,
aliasing a function or a module into another name and calling it later, and
``from bladerunner import policy`` followed by ``policy.actuators``. A plain
``import bladerunner.policy.actuators as x`` and relative imports are caught, and so are a
reference to the capability issuer outside the actuators module and the engine, and a reference
to an actuator's ``_apply`` or ``_revert`` hook (or the engine's ``_apply``) anywhere but the
guard and the engine.

They stop an unwired caller in ``src/`` and ``examples/``, not code running in the controller's
process that uses Python's reflection: that is outside the threat model.

Since ADR-014 the actuator that changes the cluster runs in another process and acts only on an
order signed with ``K_act`` (``policy.capability``). These checks follow it: only the engine
references the signer (``sign_order``); only the HTTP receiver of ``k8s.actuator`` calls
``perform``; nothing in ``src/`` or ``examples/`` imports ``k8s.actuator``; and ``k8s.actuator``
and
``k8s.contain``, its only path to the cluster, import nothing of ``bladerunner`` but the modules in
``K8S_ACTUATOR_IMPORTS``.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCAN_DIRS = ("src/bladerunner", "examples")

ACTUATORS_MODULE = "bladerunner.policy.actuators"
DOUBLES_MODULE = "bladerunner.policy.doubles"

# (relative path, receiver source) of every allowed ``<receiver>.apply(...)``.
# The engine calls the sealed base path, ``GuardedActuator.apply(actuator, order)``, never the
# ``apply`` an instance might carry; a subclass cannot redefine it (ADR-014, M4 of the c1
# review). ``GuardedActuator.apply`` calls ``self._apply``, a different attribute, so it needs no
# entry. ``session.apply`` is the HuntSession lifecycle method, not an actuator.
APPLY_ALLOWLIST = frozenset(
    {
        ("src/bladerunner/policy/engine.py", "GuardedActuator"),
        ("src/bladerunner/hunt/session.py", "self"),
        ("examples/hunt_session_demo.py", "session"),
        ("examples/signed_approval_demo.py", "session"),
        ("src/bladerunner/engine/sessions.py", "session"),  # abort: the lifecycle, not an actuator
        # prepare and sensors_ready of an operator's session (C18): the lifecycle, not an actuator
        ("src/bladerunner/engine/operator.py", "session"),
    }
)

# (relative path, receiver source) of every allowed ``<receiver>._apply`` or ``._revert``
# reference, called or not. ``GuardedActuator.apply`` and ``.revert`` call their own hooks
# after the capability check, and the engine calls its own ``_apply``, which calls
# ``actuator.apply``. Anything else reaches an actuator, or the engine's apply step, without a
# decision: ``actuator._apply(order)`` needs no capability at all.
HOOK_ALLOWLIST = frozenset(
    {
        ("src/bladerunner/policy/actuators.py", "self", "_apply"),
        ("src/bladerunner/policy/actuators.py", "self", "_revert"),
        ("src/bladerunner/policy/engine.py", "self", "_apply"),
    }
)

# The capability issuer, public once and private since. Any reference to
# either name (a call, an attribute, a name, an import) outside these modules is a violation.
ISSUER_NAMES = frozenset({"issue_capability", "_issue_capability"})
ISSUER_MODULES = frozenset(
    {
        "src/bladerunner/policy/actuators.py",
        "src/bladerunner/policy/engine.py",
    }
)

# Modules allowed to import ``bladerunner.policy.actuators``. ``remote`` is the engine's client of
# the actuator process: a ``GuardedActuator`` that sends the engine's signed order.
ACTUATORS_IMPORTERS = frozenset(
    {
        "src/bladerunner/policy/engine.py",
        "src/bladerunner/policy/doubles.py",
        "src/bladerunner/policy/remote.py",
    }
)

# The signer of the orders across processes. Only the engine signs; the capability module
# defines it. The engine's grant sender (C17) signs the K_grant orders, in the engine container.
SIGNER_NAMES = frozenset({"sign_order"})
SIGNER_MODULES = frozenset(
    {
        "src/bladerunner/policy/capability.py",
        "src/bladerunner/policy/engine.py",
        "src/bladerunner/policy/grants.py",
    }
)

# The actuator process's module. Nothing in src/ or examples/ imports it but the entry point of
# the actuator process, and it imports nothing of bladerunner but these.
K8S_ACTUATOR_MODULE = "bladerunner.k8s.actuator"
K8S_ACTUATOR_PATH = "src/bladerunner/k8s/actuator.py"
K8S_CONTAIN_PATH = "src/bladerunner/k8s/contain.py"
K8S_ISOLATE_PATH = "src/bladerunner/k8s/isolate.py"
# What rung 1 adds to the actuator process (b9): the pins, the stopper, and the vocabulary of the
# answer of ``suspend``, which the engine reads too and which imports nothing of bladerunner.
K8S_RUNG_PATHS = (
    "src/bladerunner/k8s/pins.py",
    "src/bladerunner/k8s/suspend.py",
    "src/bladerunner/k8s/release.py",
    "src/bladerunner/policy/suspension.py",
    "src/bladerunner/policy/release.py",
)
K8S_ACTUATOR_IMPORTERS = frozenset({"src/bladerunner/controller/actuator_process.py"})
K8S_ACTUATOR_IMPORTS = frozenset(
    {
        "bladerunner.k8s.client",
        "bladerunner.k8s.contain",
        "bladerunner.k8s.contain_scope",
        "bladerunner.k8s.gitops",
        "bladerunner.k8s.isolate",
        "bladerunner.k8s.pins",
        "bladerunner.k8s.receiver",
        "bladerunner.k8s.suspend",
        "bladerunner.k8s.release",
        "bladerunner.policy.capability",
        "bladerunner.policy.release",
        "bladerunner.policy.suspension",
    }
)

# (relative path, receiver source) of every allowed ``<receiver>.perform(...)``: the HTTP
# receiver of the actuator and granter processes (``k8s.receiver``), which hands the granter or
# the actuator the body it was posted.
PERFORM_ALLOWLIST = frozenset({("src/bladerunner/k8s/receiver.py", "performer")})

# Modules allowed to import ``bladerunner.policy.doubles`` from src/ or examples/.
# The demo needs a fake containment checker.
DOUBLES_IMPORTERS = frozenset({"examples/hunt_session_demo.py", "examples/signed_approval_demo.py"})

# (relative path, receiver source) of every allowed ``<receiver>.execute(...)``.
# The legacy orchestrator is observe-only since the legacy close (LOG/ALERT
# only); it is the single documented exception. The signed-approval demo calls
# ``PolicyEngine.execute``, the engine's own entry point, never an actuator. The engine's
# operator commands (C18) call it on a decision that required a signature and found it.
EXECUTE_ALLOWLIST = frozenset(
    {
        ("src/bladerunner/core/orchestrator.py", "actuator"),
        ("examples/signed_approval_demo.py", "engine"),
        ("src/bladerunner/engine/operator.py", "engine"),
    }
)

Site = tuple[str, int, str]


def _module_files() -> list[Path]:
    files: list[Path] = []
    for d in SCAN_DIRS:
        files.extend(sorted((ROOT / d).rglob("*.py")))
    return files


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _sources() -> list[tuple[str, str]]:
    return [(_rel(p), p.read_text(encoding="utf-8")) for p in _module_files()]


def _package(rel: str) -> str:
    """Dotted package of a module path, for resolving relative imports."""
    parts = rel.removesuffix(".py").split("/")
    if parts[0] == "src":
        parts = parts[1:]
    parts = parts[:-1]
    return ".".join(parts)


def attribute_calls(rel: str, source: str, name: str) -> list[Site]:
    """Every ``<receiver>.<name>(...)`` call: (path, line, receiver source)."""
    sites: list[Site] = []
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == name
        ):
            sites.append((rel, node.lineno, ast.unparse(node.func.value)))
    return sites


def imported_modules(rel: str, source: str) -> list[tuple[int, str]]:
    """Absolute dotted names a module imports, relative forms resolved.

    ``from a import b`` yields both ``a`` and ``a.b`` so that importing a
    submodule through its package is seen too.
    """
    found: list[tuple[int, str]] = []
    pkg = _package(rel).split(".") if _package(rel) else []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found.extend((node.lineno, alias.name) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = pkg[: len(pkg) - (node.level - 1)] if node.level > 1 else pkg
                module = ".".join([*base, *([node.module] if node.module else [])])
            else:
                module = node.module or ""
            found.append((node.lineno, module))
            found.extend((node.lineno, f"{module}.{alias.name}") for alias in node.names)
    return found


def check_apply(sources: list[tuple[str, str]]) -> list[str]:
    """``.apply`` calls outside the exact allowlist, plus stale entries."""
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for rel, src in sources:
        for path, line, receiver in attribute_calls(rel, src, "apply"):
            if (path, receiver) in APPLY_ALLOWLIST:
                seen.add((path, receiver))
            else:
                problems.append(f"{path}:{line}: {receiver}.apply(...) is not allowlisted")
    return problems + _stale("apply", APPLY_ALLOWLIST, seen)


def check_revert(sources: list[tuple[str, str]]) -> list[str]:
    """Any attribute call named ``revert`` (definitions are fine)."""
    return [
        f"{path}:{line}: {receiver}.revert(...) is forbidden"
        for rel, src in sources
        for path, line, receiver in attribute_calls(rel, src, "revert")
    ]


def check_execute(sources: list[tuple[str, str]]) -> list[str]:
    """``.execute`` calls outside the exact allowlist, plus stale entries."""
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for rel, src in sources:
        for path, line, receiver in attribute_calls(rel, src, "execute"):
            if (path, receiver) in EXECUTE_ALLOWLIST:
                seen.add((path, receiver))
            else:
                problems.append(f"{path}:{line}: {receiver}.execute(...) is not allowlisted")
    return problems + _stale("execute", EXECUTE_ALLOWLIST, seen)


def check_hooks(sources: list[tuple[str, str]]) -> list[str]:
    """Any reference to an attribute ``_apply`` or ``_revert`` outside the exact allowlist.

    Definitions (``def _apply``) are not attribute references and are fine.
    """
    problems: list[str] = []
    seen: set[tuple[str, str, str]] = set()
    for rel, src in sources:
        for node in ast.walk(ast.parse(src)):
            if not (isinstance(node, ast.Attribute) and node.attr in ("_apply", "_revert")):
                continue
            site = (rel, ast.unparse(node.value), node.attr)
            if site in HOOK_ALLOWLIST:
                seen.add(site)
            else:
                problems.append(f"{rel}:{node.lineno}: {site[1]}.{node.attr} is not allowlisted")
    stale = [
        f"stale hook allowlist entry: {path} {receiver}.{attr}"
        for path, receiver, attr in sorted(HOOK_ALLOWLIST - seen)
    ]
    return problems + stale


def check_issuer(sources: list[tuple[str, str]]) -> list[str]:
    """Any reference to the capability issuer outside the actuators module and the engine."""
    problems: list[str] = []
    for rel, src in sources:
        if rel in ISSUER_MODULES:
            continue
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Attribute) and node.attr in ISSUER_NAMES:
                name = node.attr
            elif isinstance(node, ast.Name) and node.id in ISSUER_NAMES:
                name = node.id
            elif isinstance(node, ast.alias) and node.name in ISSUER_NAMES:
                name = node.name
            else:
                continue
            problems.append(f"{rel}:{getattr(node, 'lineno', 0)}: references {name}")
    return problems


def check_signer(sources: list[tuple[str, str]]) -> list[str]:
    """Any reference to the order signer outside the capability module and the engine."""
    problems: list[str] = []
    for rel, src in sources:
        if rel in SIGNER_MODULES:
            continue
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.Attribute) and node.attr in SIGNER_NAMES:
                name = node.attr
            elif isinstance(node, ast.Name) and node.id in SIGNER_NAMES:
                name = node.id
            elif isinstance(node, ast.alias) and node.name in SIGNER_NAMES:
                name = node.name
            else:
                continue
            problems.append(f"{rel}:{getattr(node, 'lineno', 0)}: references {name}")
    return problems


def check_perform(sources: list[tuple[str, str]]) -> list[str]:
    """``.perform`` calls outside the exact allowlist, plus stale entries."""
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for rel, src in sources:
        for path, line, receiver in attribute_calls(rel, src, "perform"):
            if (path, receiver) in PERFORM_ALLOWLIST:
                seen.add((path, receiver))
            else:
                problems.append(f"{path}:{line}: {receiver}.perform(...) is not allowlisted")
    return problems + _stale("perform", PERFORM_ALLOWLIST, seen)


def check_k8s_actuator(sources: list[tuple[str, str]]) -> list[str]:
    """Who imports the actuator process's module, and what of bladerunner it imports."""
    problems: list[str] = []
    for rel, src in sources:
        for line, module in imported_modules(rel, src):
            if _under(module, K8S_ACTUATOR_MODULE) and rel not in K8S_ACTUATOR_IMPORTERS:
                problems.append(f"{rel}:{line}: imports {K8S_ACTUATOR_MODULE}")
            if (
                rel in (K8S_ACTUATOR_PATH, K8S_CONTAIN_PATH, K8S_ISOLATE_PATH, *K8S_RUNG_PATHS)
                and _under(module, "bladerunner")
                and not any(_under(module, allowed) for allowed in K8S_ACTUATOR_IMPORTS)
            ):
                problems.append(f"{rel}:{line}: the actuator process imports {module}")
    return problems


def _under(module: str, base: str) -> bool:
    return module == base or module.startswith(base + ".")


def check_imports(sources: list[tuple[str, str]]) -> list[str]:
    """Imports of the actuators module and of the doubles, outside the allowlists."""
    problems: list[str] = []
    for rel, src in sources:
        for line, module in imported_modules(rel, src):
            if _under(module, ACTUATORS_MODULE) and rel not in ACTUATORS_IMPORTERS:
                problems.append(f"{rel}:{line}: imports {ACTUATORS_MODULE}")
            if _under(module, DOUBLES_MODULE) and rel not in DOUBLES_IMPORTERS:
                problems.append(f"{rel}:{line}: imports {DOUBLES_MODULE}")
    return problems


def check_process_killer(sources: list[tuple[str, str]]) -> list[str]:
    """Any construction of ``ProcessKillerActuator`` (its class definition is fine)."""
    problems: list[str] = []
    for rel, src in sources:
        for node in ast.walk(ast.parse(src)):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            if name == "ProcessKillerActuator":
                problems.append(f"{rel}:{node.lineno}: ProcessKillerActuator is instantiated")
    return problems


def _stale(
    kind: str,
    allowlist: frozenset[tuple[str, str]],
    seen: set[tuple[str, str]],
) -> list[str]:
    return [
        f"stale {kind} allowlist entry: {path} {receiver}"
        for path, receiver in sorted(allowlist - seen)
    ]


def _stale_modules(
    allowlist: frozenset[str], module: str, sources: list[tuple[str, str]]
) -> list[str]:
    importers = {
        rel for rel, src in sources if any(_under(m, module) for _, m in imported_modules(rel, src))
    }
    return [
        f"stale import allowlist entry: {rel} ({module})" for rel in sorted(allowlist - importers)
    ]


# --- the real tree -------------------------------------------------------------------


def test_scan_sees_the_expected_modules() -> None:
    rels = {rel for rel, _ in _sources()}
    assert "src/bladerunner/policy/engine.py" in rels
    assert "src/bladerunner/policy/actuators.py" in rels
    assert "examples/hunt_session_demo.py" in rels


def test_only_the_engine_applies_an_actuator() -> None:
    assert check_apply(_sources()) == []


def test_only_the_guard_and_the_engine_reach_an_apply_hook() -> None:
    assert check_hooks(_sources()) == []


def test_only_the_engine_references_the_capability_issuer() -> None:
    assert check_issuer(_sources()) == []


def test_the_capability_issuer_is_not_public() -> None:
    from bladerunner.policy import actuators, engine

    assert not any(name in actuators.__all__ for name in ISSUER_NAMES)
    assert not hasattr(actuators, "issue_capability")
    assert not hasattr(engine, "issue_capability")
    assert hasattr(actuators, "_issue_capability")


def test_nobody_calls_revert() -> None:
    assert check_revert(_sources()) == []


def test_only_the_engine_imports_the_actuators_module() -> None:
    sources = _sources()
    assert check_imports(sources) == []
    assert _stale_modules(ACTUATORS_IMPORTERS, ACTUATORS_MODULE, sources) == []
    assert _stale_modules(DOUBLES_IMPORTERS, DOUBLES_MODULE, sources) == []


def test_no_new_legacy_execute_call_sites() -> None:
    assert check_execute(_sources()) == []


def test_the_process_killer_is_never_instantiated() -> None:
    assert check_process_killer(_sources()) == []


def test_only_the_engine_signs_orders() -> None:
    assert check_signer(_sources()) == []


def test_only_the_receiver_performs_an_order() -> None:
    assert check_perform(_sources()) == []


def test_the_actuator_process_keeps_to_its_own_imports() -> None:
    sources = _sources()
    assert {K8S_ACTUATOR_PATH, K8S_CONTAIN_PATH, K8S_ISOLATE_PATH} <= {rel for rel, _ in sources}
    assert check_k8s_actuator(sources) == []


# --- where the session's gates live ---------------------------------------------------

HUNT = ROOT / "src" / "bladerunner" / "hunt"
SESSION_MAX_LINES = 1_700


def _defined_methods(path: Path, cls: str) -> set[str]:
    """Names of the functions defined directly in class ``cls`` of ``path``."""
    assert path.is_file(), f"{path.name} does not exist"
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.ClassDef) and node.name == cls:
            return {item.name for item in node.body if isinstance(item, ast.FunctionDef)}
    raise AssertionError(f"{path.name} has no class {cls}")


def test_the_engine_gate_and_the_approval_gate_live_outside_the_session() -> None:
    assert "bind_engine" in _defined_methods(HUNT / "engine_gate.py", "_EngineGate")
    assert "settle_approval" in _defined_methods(HUNT / "approval_gate.py", "_ApprovalGate")
    session = HUNT / "session.py"
    assert "bind_engine" not in _defined_methods(session, "HuntSession")
    assert "settle_approval" not in _defined_methods(session, "HuntSession")
    lines = len(session.read_text(encoding="utf-8").splitlines())
    assert lines < SESSION_MAX_LINES, f"session.py has {lines} lines"


# --- red proofs: each check reports a violating probe ---------------------------------

OTHER = "src/bladerunner/other.py"

ROUTE_ONE = """\
from bladerunner.policy import engine


def run(actuator, target):
    cap = engine.issue_capability("dc-1", actuator.action, target)
    return engine.PolicyEngine._apply(actuator, engine.ActionOrder("dc-1", target, cap))
"""

ROUTE_TWO = """\
def run(actuator, target, ActionOrder):
    return actuator._apply(ActionOrder("dc-1", target, None))
"""


@pytest.mark.parametrize(
    ("check", "rel", "source", "needle"),
    [
        (check_apply, OTHER, "def f(x, order):\n    x.apply(order)\n", "x.apply"),
        (
            check_apply,
            "src/bladerunner/policy/engine.py",
            "def f(x, order):\n    x.apply(order)\n",
            "x.apply",
        ),
        (check_revert, OTHER, "def f(a, o):\n    a.revert(o)\n", "a.revert"),
        (
            check_imports,
            OTHER,
            "from bladerunner.policy.actuators import GuardedActuator\n",
            "imports bladerunner.policy.actuators",
        ),
        (
            check_imports,
            OTHER,
            "import bladerunner.policy.actuators\n",
            "imports bladerunner.policy.actuators",
        ),
        (
            check_imports,
            OTHER,
            "import bladerunner.policy.actuators as x\n",
            "imports bladerunner.policy.actuators",
        ),
        (
            check_imports,
            "src/bladerunner/hunt/x.py",
            "from ..policy import actuators\n",
            "imports bladerunner.policy.actuators",
        ),
        (
            check_imports,
            "src/bladerunner/policy/other.py",
            "from .actuators import GuardedActuator\n",
            "imports bladerunner.policy.actuators",
        ),
        (
            check_imports,
            "src/bladerunner/policy/other.py",
            "from . import actuators\n",
            "imports bladerunner.policy.actuators",
        ),
        (
            check_imports,
            "src/bladerunner/policy/other.py",
            "from bladerunner.policy import actuators\n",
            "imports bladerunner.policy.actuators",
        ),
        (
            check_imports,
            OTHER,
            "from bladerunner.policy.doubles import FakeContainmentChecker\n",
            "imports bladerunner.policy.doubles",
        ),
        (check_execute, OTHER, "def f(a, x):\n    a.execute(x)\n", "a.execute"),
        (
            check_execute,
            "src/bladerunner/core/orchestrator.py",
            "def f(other, x):\n    other.execute(x)\n",
            "other.execute",
        ),
        (
            check_process_killer,
            OTHER,
            "x = ProcessKillerActuator(1)\n",
            "ProcessKillerActuator is instantiated",
        ),
        (
            check_process_killer,
            OTHER,
            "import m\nx = m.ProcessKillerActuator(1)\n",
            "ProcessKillerActuator is instantiated",
        ),
        # The public issuer and the engine's apply step.
        (check_issuer, "examples/x.py", ROUTE_ONE, "references issue_capability"),
        (check_hooks, "examples/x.py", ROUTE_ONE, "engine.PolicyEngine._apply is not allowlisted"),
        # Route 2: the hook itself, with no capability at all.
        (check_hooks, OTHER, ROUTE_TWO, "actuator._apply is not allowlisted"),
        (check_hooks, OTHER, "def f(a, o):\n    a._revert(o)\n", "a._revert is not allowlisted"),
        (check_hooks, OTHER, "f = PolicyEngine._apply\n", "PolicyEngine._apply is not allowlisted"),
        (
            check_hooks,
            "src/bladerunner/policy/doubles.py",
            "def f(spy, o):\n    spy._apply(o)\n",
            "spy._apply is not allowlisted",
        ),
        (
            check_hooks,
            "src/bladerunner/policy/engine.py",
            "def f(actuator, o):\n    actuator._apply(o)\n",
            "actuator._apply is not allowlisted",
        ),
        (
            check_issuer,
            OTHER,
            "from bladerunner.policy.engine import _issue_capability\n",
            "references _issue_capability",
        ),
        (
            check_issuer,
            OTHER,
            "c = _issue_capability('dc-1', a, t)\n",
            "references _issue_capability",
        ),
        # ADR-014: the signer, the receiver and the actuator process's imports.
        (
            check_signer,
            OTHER,
            "from bladerunner.policy.capability import sign_order\n",
            "references sign_order",
        ),
        (check_signer, "examples/x.py", "e = capability.sign_order(k, o)\n", "references"),
        (check_perform, OTHER, "def f(a, e):\n    a.perform(e)\n", "a.perform"),
        (
            check_perform,
            K8S_ACTUATOR_PATH,
            "def f(other, e):\n    other.perform(e)\n",
            "other.perform",
        ),
        (
            check_k8s_actuator,
            "src/bladerunner/policy/engine.py",
            "from bladerunner.k8s.actuator import QuarantineLabelActuator\n",
            "imports bladerunner.k8s.actuator",
        ),
        (
            check_k8s_actuator,
            "src/bladerunner/k8s/other.py",
            "from . import actuator\n",
            "imports bladerunner.k8s.actuator",
        ),
        (
            check_k8s_actuator,
            K8S_ACTUATOR_PATH,
            "from bladerunner.policy.engine import PolicyEngine\n",
            "the actuator process imports bladerunner.policy.engine",
        ),
        (
            check_k8s_actuator,
            K8S_ACTUATOR_PATH,
            "import bladerunner.hunt.session\n",
            "the actuator process imports bladerunner.hunt.session",
        ),
    ],
)
def test_each_check_reports_a_violating_probe(check, rel: str, source: str, needle: str) -> None:  # type: ignore[no-untyped-def]
    problems = check([(rel, source)])
    assert any(needle in p for p in problems), problems


def test_a_stale_allowlist_entry_is_reported() -> None:
    assert any("stale apply" in p for p in check_apply([(OTHER, "x = 1\n")]))
    assert any("stale execute" in p for p in check_execute([(OTHER, "x = 1\n")]))
    assert _stale_modules(ACTUATORS_IMPORTERS, ACTUATORS_MODULE, [(OTHER, "x = 1\n")])
    assert any("stale hook" in p for p in check_hooks([(OTHER, "x = 1\n")]))
    assert any("stale perform" in p for p in check_perform([(OTHER, "x = 1\n")]))


def test_definitions_and_allowed_sites_are_not_reported() -> None:
    assert check_revert([(OTHER, "class A:\n    def revert(self, o):\n        pass\n")]) == []
    assert check_process_killer([(OTHER, "class ProcessKillerActuator:\n    pass\n")]) == []
    ok = [
        (
            "src/bladerunner/policy/engine.py",
            "def f(actuator, o):\n    GuardedActuator.apply(actuator, o)\n",
        )
    ]
    assert not any("not allowlisted" in p for p in check_apply(ok))
    hooks = [("src/bladerunner/policy/engine.py", "def f(self, o):\n    self._apply(o)\n")]
    assert not any("not allowlisted" in p for p in check_hooks(hooks))
    assert not any(
        "not allowlisted" in p
        for p in check_hooks([(OTHER, "class A:\n    def _apply(self, o):\n        pass\n")])
    )
    issuer = "def _issue_capability(d, a, t):\n    pass\n"
    assert check_issuer([("src/bladerunner/policy/actuators.py", issuer)]) == []
    signer = "def sign_order(k, o):\n    pass\n"
    assert check_signer([("src/bladerunner/policy/capability.py", signer)]) == []
    own = "from bladerunner.k8s.client import KubeClient\nimport bladerunner.policy.capability\n"
    assert check_k8s_actuator([(K8S_ACTUATOR_PATH, own)]) == []


# --- the engine reaches no Kubernetes code ------------------------


def check_engine_imports(sources: list[tuple[str, str]]) -> list[str]:
    """The engine container's modules import nothing of ``bladerunner.k8s``: it holds no API
    credentials, and the sensor names it checks live in ``hunt.sensor_names``."""
    return [
        f"{rel}:{line}: imports {module}"
        for rel, src in sources
        if rel.startswith("src/bladerunner/engine/")
        for line, module in imported_modules(rel, src)
        if _under(module, "bladerunner.k8s")
    ]


def test_the_engine_imports_nothing_of_k8s() -> None:
    assert check_engine_imports(_sources()) == []
    assert (
        check_engine_imports(
            [
                (
                    "src/bladerunner/engine/x.py",
                    "from bladerunner.k8s.ephemeral import parse_sensor_name\n",
                )
            ]
        )
        != []
    )


def test_the_sensor_names_live_in_a_neutral_module() -> None:
    from bladerunner.hunt import sensor_names
    from bladerunner.k8s import ephemeral

    assert ephemeral.sensor_name is sensor_names.sensor_name
    assert ephemeral.parse_sensor_name is sensor_names.parse_sensor_name
    assert ephemeral.MAX_GENERATION == sensor_names.MAX_GENERATION
