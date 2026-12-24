"""The Blackbox CI lane runs the TypeScript half of the suite (whole-branch review of the 1.10 line, tests MUST 2).

The TypeScript clients, fakes and parity checks run through the repository's own ``node_modules/.bin/tsx`` and
``tsc``, and each such test skips on a machine without them, so a lane that installs no Node packages skips them all
without a word: the conformance suite's TypeScript targets, the TypeScript listener proof, the old-engine guard, the
``tsc`` type check and the check that the committed ``dist/`` matches its sources. This test fails the lane when it
can not run them: in CI (``CI`` set) node must be new enough to run TypeScript directly, and both tools must be in
place. Outside CI it says why it skips; locally each TypeScript test names what it is missing.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
TOOLS = {"tsx": REPO / "node_modules" / ".bin" / "tsx", "tsc": REPO / "node_modules" / ".bin" / "tsc"}
#: The oldest node that runs a .ts file by itself (the OpenClaw tier and shell-file parity tests need it).
NODE_RUNS_TYPESCRIPT = (22, 18)

pytestmark = pytest.mark.skipif(not os.environ.get("CI"), reason="checks the CI runner's tools (CI not set)")


def test_the_ci_runner_has_a_node_that_runs_typescript():
    node = shutil.which("node")
    assert node, "node is not installed in the Blackbox CI lane: its TypeScript tests would all skip"
    found = re.match(r"v(\d+)\.(\d+)", subprocess.run([node, "--version"], capture_output=True, text=True,
                                                      check=True).stdout)
    assert found and tuple(map(int, found.groups())) >= NODE_RUNS_TYPESCRIPT


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_the_ci_runner_has_the_repositorys_typescript_tools(tool):
    path = TOOLS[tool]
    assert path.exists(), f"{path.relative_to(REPO)} is missing in CI (no npm ci): the tests that use it would skip"
    assert subprocess.run([str(path), "--version"], capture_output=True, text=True, timeout=60,
                          check=False).returncode == 0
