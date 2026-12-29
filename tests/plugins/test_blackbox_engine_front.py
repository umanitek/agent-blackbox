"""Every outside caller goes through the Engine or the SDK, never builds engine pieces itself (engine SDK design
§12, I5; DEC-283). A RATCHET: today's offenders are listed in ``engine_front_baseline.json`` and may only go
down; a new offender, or one more of an old kind in a file, fails.

What an OUTSIDE CALLER is here: a route handler (``dashboard/``), the desktop link (``desktop/``) and every CLI
command module (``cli.py``, ``*/cli.py``, ``*_command.py``, ``*/command.py``, ``*/report_cli/``).

What it may not do (each a rule, counted per file):
- ``config``      — load the settings itself (``load_blackbox_config(...)``): the Engine's reader does;
- ``dkg_client``  — build a graph client (``DkgClient(...)``, ``DkgClient.for_config(...)``, ``LocalGraphClient(...)``);
- ``ruleset``     — reach the ruleset directly (``ruleset.get(...)``);
- ``key_file``    — read the owner key itself (``session_token.read()``): the SDK's ``connect()`` does;
- ``engine_port`` — talk to the engine's own HTTP port with a hand-written path (a ``"/api/..."`` literal)
  outside ``dashboard/`` (where such literals ARE the routes): the SDK client does.

THE HOT PATH IS THE NAMED EXCEPTION (:data:`HOT_PATH`): Hermes' hooks (``guard``), the agent hook runner and
its local judgement (``agent_hooks/protect``) and the pure detectors (``detection``) judge in-process by
design — fail-open, offline, microseconds — and are never outside callers. The Engine and the kernel own
the wiring (:data:`OWNERS`). Each package building its own pieces inside itself is not an outside call.

Lower a count in the baseline in the commit that removes an offence (the test says which).
"""

from __future__ import annotations

import ast
import json
from collections import Counter
from pathlib import Path

PLUGIN = Path(__file__).resolve().parents[2] / "plugins" / "blackbox"
BASELINE = Path(__file__).with_name("engine_front_baseline.json")
#: Judged in-process by design (fail-open, offline): never an outside caller.
HOT_PATH = ("guard/", "agent_hooks/protect/", "detection/")
#: Where the wiring lives.
OWNERS = ("engine/", "kernel/", "sdk/")
RULES = ("config", "dkg_client", "ruleset", "key_file", "engine_port")


def is_outside_caller(rel: str) -> bool:
    """True for a route handler, the desktop link or a CLI command module (*rel*: plugin-relative, '/')."""
    if rel.startswith(HOT_PATH + OWNERS) or "/tests/" in rel or rel.startswith("devtools/"):
        return False
    name = rel.rsplit("/", 1)[-1]
    return (rel.startswith(("dashboard/", "desktop/")) or name in ("cli.py", "command.py")
            or name.endswith("_command.py") or "/report_cli/" in rel)


def _called(node: ast.Call) -> tuple[str, str]:
    """(object name, called name) of a call: ``ruleset.get(...)`` -> ("ruleset", "get"); ``f(...)`` -> ("", "f")."""
    func = node.func
    if isinstance(func, ast.Attribute):
        owner = func.value
        return (owner.id if isinstance(owner, ast.Name) else owner.attr if isinstance(owner, ast.Attribute) else "",
                func.attr)
    return ("", func.id) if isinstance(func, ast.Name) else ("", "")


def offences(rel: str, source: str) -> Counter:
    """How many times file *rel* (its *source*) breaks each rule; empty for a file that is not an outside caller."""
    found: Counter = Counter()
    if not is_outside_caller(rel):
        return found
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            owner, name = _called(node)
            if name == "load_blackbox_config":
                found["config"] += 1
            elif name in ("DkgClient", "LocalGraphClient") or (owner == "DkgClient" and name == "for_config"):
                found["dkg_client"] += 1
            elif owner == "ruleset" and name == "get":
                found["ruleset"] += 1
            elif owner == "session_token" and name == "read":
                found["key_file"] += 1
        elif (isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.startswith("/api/")
              and not rel.startswith("dashboard/")):
            found["engine_port"] += 1
    return found


def tree_offences() -> dict[str, int]:
    """``{"<file>::<rule>": count}`` for the whole plugin."""
    counts: dict[str, int] = {}
    for path in sorted(PLUGIN.rglob("*.py")):
        rel = path.relative_to(PLUGIN).as_posix()
        for rule, count in offences(rel, path.read_text(encoding="utf-8")).items():
            counts[f"{rel}::{rule}"] = count
    return counts


# -- the rules catch what they name --------------------------------------------------------------------------
def test_each_rule_catches_its_offence_in_an_outside_caller():
    source = """
from ..kernel import config, session_token
from .. import ruleset
from ..kernel.dkg_client import DkgClient
def handler():
    cfg = config.load_blackbox_config()
    client = DkgClient.for_config(cfg)
    other = DkgClient("http://x")
    rules = ruleset.get(cfg)
    token = session_token.read()
    return post("/api/settings", token)
"""
    assert offences("approvals/new_command.py", source) == Counter(
        {"config": 1, "dkg_client": 2, "ruleset": 1, "key_file": 1, "engine_port": 1})
    assert offences("dashboard/new_routes/__init__.py", source)["engine_port"] == 0   # there, "/api/" is a route


def test_the_hot_path_and_the_owners_are_never_outside_callers():
    for rel in ("guard/hooks.py", "agent_hooks/protect/judge_here.py", "agent_hooks/protect/runner.py",
                "detection/finding.py", "engine/facade.py", "kernel/config.py", "sdk/python/blackbox/client.py"):
        assert not is_outside_caller(rel), rel
    for rel in ("cli.py", "dashboard/server.py", "desktop/dashboard_link.py", "approvals/approve_command.py",
                "sync/command.py", "overrides/cli.py", "community/report_cli/report_command.py"):
        assert is_outside_caller(rel), rel


def test_a_package_building_its_own_pieces_is_not_an_outside_call():
    assert offences("sync/refresh.py", "c = DkgClient.for_config(load_blackbox_config())") == Counter()


# -- the ratchet ---------------------------------------------------------------------------------------------
def test_no_outside_caller_adds_an_offence_and_the_baseline_only_shrinks():
    baseline: dict[str, int] = json.loads(BASELINE.read_text(encoding="utf-8"))["offences"]
    now = tree_offences()
    new = {key: count for key, count in now.items() if count > baseline.get(key, 0)}
    assert not new, ("an outside caller builds engine pieces itself or calls the engine's port by hand; go through "
                     f"the Engine or the SDK client (design §12): {new}")
    shrunk = {key: (baseline[key], now.get(key, 0)) for key in baseline if now.get(key, 0) < baseline[key]}
    assert not shrunk, f"an offence went away: lower (or remove) it in engine_front_baseline.json: {shrunk}"


def test_the_baseline_names_only_known_rules():
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))["offences"]
    assert all(key.split("::")[1] in RULES for key in baseline)
