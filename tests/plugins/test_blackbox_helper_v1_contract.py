"""The root helper's v1 contract rows (engine SDK design §14.2.2–§14.2.4, M6): seven ``helper`` rows, open to every
caller (the signature proves the helper, like ``hooks.event``), each delegated to the shield endpoint that answers
today, and marked internal — the spec lists them, the public Python and TypeScript clients have none of them.

Contracts:
- the helper rows are exactly the three plan GETs and the four report POSTs, in the ``helper`` tag, every scope,
  ``internal``, and each one is delegated (``dashboard.v1_routes.DELEGATED``) to exactly one old shield endpoint;
- ``openapi.json`` lists each with ``x-internal: true``; the generated client route tables (Python ``routes.py``,
  TypeScript ``generated/models.ts``) name none of them;
- drift guard (§14.2.3): the Rust helper's path table (``V1_ROUTES``, pairs of the old path and the v1 path) is
  exactly the contract's helper rows and their delegation targets — the two halves can not drift apart.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from _blackbox_loader import load_blackbox

from plugins.blackbox.engine import contract

ROOT = Path(__file__).resolve().parents[2]
SDK = ROOT / "plugins" / "blackbox" / "sdk"
HELPER_SRC = ROOT / "plugins" / "blackbox" / "helper" / "src"
#: One pair of the Rust table: ("<the old shield path>", "<the v1 helper path>").
RUST_TABLE = re.compile(r"\bconst V1_ROUTES\s*:")
RUST_PAIR = re.compile(r'\("(/api/[^"]+)",\s*"(/api/v1/helper/[^"]+)"\)')

EXPECTED = {
    ("GET", "/api/v1/helper/plans/network"): "/api/shields/network-shield/api/enforcement",
    ("GET", "/api/v1/helper/plans/files"): "/api/shields/file-shield/api/watch-plan",
    ("GET", "/api/v1/helper/plans/system"): "/api/shields/network-shield/api/system-plan",
    ("POST", "/api/v1/helper/reports/network"): "/api/shields/network-shield/api/enforcer-report",
    ("POST", "/api/v1/helper/reports/files"): "/api/shields/file-shield/api/file-report",
    ("POST", "/api/v1/helper/reports/system"): "/api/shields/network-shield/api/system-report",
    ("POST", "/api/v1/helper/reports/incident"): "/api/shields/network-shield/api/incident-collection",
}


def _helper_rows() -> list:
    return [route for route in contract.ROUTES if route.tag == "helper"]


def _targets() -> dict:
    """operation -> the old shield path its delegate answers through."""
    shields_routes = load_blackbox("dashboard.shields_routes.api_routes")
    return {operation: f"/api/shields/{target.shield}/api/{target.name}"
            for operation, target in shields_routes.HELPER_V1_TARGETS.items()}


def test_the_helper_rows_are_the_seven_plan_and_report_calls_open_internal_and_delegated():
    rows = _helper_rows()
    assert {(route.method, route.path) for route in rows} == set(EXPECTED)
    v1_routes = load_blackbox("dashboard.v1_routes")
    targets = _targets()
    for route in rows:
        assert route.internal and route.scopes == (contract.OWNER, contract.AGENT, contract.UNIDENTIFIED), route.operation
        assert route.operation in v1_routes.DELEGATED, route.operation
        assert targets[route.operation] == EXPECTED[(route.method, route.path)], route.operation
    assert set(targets) == {route.operation for route in rows}
    assert {route.operation for route in contract.ROUTES if route.internal} == {route.operation for route in rows}


def test_the_spec_lists_the_helper_rows_marked_internal_and_the_public_ones_not():
    spec = json.loads((SDK / "openapi.json").read_text(encoding="utf-8"))
    for route in contract.ROUTES:
        operation = spec["paths"][route.path][route.method.lower()]
        assert operation.get("x-internal", False) is route.internal, route.operation


def test_the_public_clients_generate_nothing_for_the_helper_rows():
    python_routes = (SDK / "python" / "blackbox" / "routes.py").read_text(encoding="utf-8")
    typescript = (SDK / "typescript" / "src" / "generated" / "models.ts").read_text(encoding="utf-8")
    for route in _helper_rows():
        assert route.path not in python_routes and route.operation not in python_routes, route.operation
        assert route.path not in typescript and route.operation not in typescript, route.operation
    public = [route for route in contract.ROUTES if not route.internal]
    assert all(route.path in python_routes and route.path in typescript for route in public)


def _rust_table() -> tuple[Path, list[tuple[str, str]]]:
    # The file that DEFINES the table (others name it: the link's route memory, its tests).
    holders = [path for path in sorted(HELPER_SRC.rglob("*.rs")) if RUST_TABLE.search(path.read_text(encoding="utf-8"))]
    assert len(holders) == 1, f"the helper must hold ONE V1_ROUTES table under {HELPER_SRC} (found {holders})"
    return holders[0], RUST_PAIR.findall(holders[0].read_text(encoding="utf-8"))


def test_the_rust_helpers_path_table_is_the_contracts_helper_rows():
    """§14.2.3's drift guard: link.rs (or the module holding ``V1_ROUTES``) pairs each old path with its v1 path; the
    pairs are exactly the contract's helper rows and the shield endpoints they delegate to."""
    holder, pairs = _rust_table()
    targets = _targets()
    contract_pairs = {(targets[route.operation], route.path) for route in _helper_rows()}
    assert len(pairs) == len(set(pairs)) == len(EXPECTED), (holder, pairs)
    assert set(pairs) == contract_pairs, (holder, set(pairs) ^ contract_pairs)
