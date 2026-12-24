"""The SDK the install bundles accepts the engine the same install runs (the Linux live proof of U2, HIGH): a bundled
SDK whose minimum is above its own tree's engine version refuses that engine — every OpenClaw call refused, every
CLI command through the SDK failing — so the minimum is never above it. Both clients name the same minimum. The
release bump raises both together; this guard keeps them in step.
"""

from __future__ import annotations

import re
from pathlib import Path

from _blackbox_loader import load_blackbox

REPO = Path(__file__).resolve().parents[2]


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


def test_the_bundled_sdks_minimum_is_never_above_its_own_engine():
    engine_version = load_blackbox("kernel.constants").__version__
    python_minimum = load_blackbox("kernel.bundled_sdk").client().MIN_ENGINE_VERSION
    ts = (REPO / "plugins/blackbox/sdk/typescript/src/client.ts").read_text(encoding="utf-8")
    ts_minimum = re.search(r'MIN_ENGINE_VERSION = "([^"]+)"', ts).group(1)
    assert python_minimum == ts_minimum, (python_minimum, ts_minimum)
    assert _version(python_minimum) <= _version(engine_version), (python_minimum, engine_version)


def test_the_changelog_names_the_minimum_the_clients_enforce():
    """The benchmark's mismatch (DEC-301): the changelog said 1.10.0 while both clients accept 1.9.1. A reader is
    told the version the code holds them to."""
    python_minimum = load_blackbox("kernel.bundled_sdk").client().MIN_ENGINE_VERSION
    changelog = (REPO / "plugins/blackbox/sdk/CHANGELOG.md").read_text(encoding="utf-8")
    stated = re.findall(r"Needs Blackbox (\d+(?:\.\d+)*) or newer", changelog)
    assert stated and stated[0] == python_minimum, (stated, python_minimum)


def test_no_sdk_page_states_another_minimum_than_the_clients():
    """The reviewer's finding: the docs said "1.10 or newer" while the clients accept 1.9.1 (DEC-301). A page states
    the minimum by name (``MIN_ENGINE_VERSION``), or the clients' own number, never another."""
    python_minimum = load_blackbox("kernel.bundled_sdk").client().MIN_ENGINE_VERSION
    stated = re.compile(r"(?:Blackbox |to |\()(\d+\.\d+(?:\.\d+)?) or newer|needs Blackbox (\d+\.\d+(?:\.\d+)?)")
    for page in sorted((REPO / "plugins/blackbox/docs/sdk").rglob("*.md")):
        for found in stated.finditer(page.read_text(encoding="utf-8")):
            version = found.group(1) or found.group(2)
            assert _version(version) == _version(python_minimum), (page.name, found.group(0), python_minimum)
