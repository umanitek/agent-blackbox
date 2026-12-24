"""The OpenClaw bridge reads every v1 Finding tier as the source its own checks know, and never shares a local one
(BB-127, DEC-315).

v1 gained the tier "local" (Blackbox's built-in checks of this machine: secrets, the engine, the root helper, the
model review) and names "heuristic"; the bridge's ``verdictClient.ts`` mapped only verified, community and custom and
read every other tier as "community" — a shared-pool match it may report. Contracts: verified is the bridge's
"public", community and custom keep their names, heuristic is "heuristic", local is "secret" (a source the bridge
never sends off the machine, NEVER_SHARED_SOURCES), and a tier it does not know is "secret" too, never "community".
Red on d5486edc43.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

NODE = shutil.which("node")
HARNESS = Path(__file__).with_name("openclaw_v1_tiers.mjs")
#: Node loads a .ts file as it is (type stripping) from this version on.
NODE_RUNS_TYPESCRIPT = (22, 18)


def _node_runs_typescript() -> bool:
    if not NODE:
        return False
    version = subprocess.run([NODE, "--version"], capture_output=True, text=True, timeout=30, check=False).stdout
    found = re.match(r"v(\d+)\.(\d+)", version.strip())
    return bool(found) and (int(found.group(1)), int(found.group(2))) >= NODE_RUNS_TYPESCRIPT


@pytest.mark.skipif(not _node_runs_typescript(), reason="node >= 22.18 loads the bridge's .ts files")
def test_every_v1_tier_is_a_source_the_bridge_knows_and_local_never_leaves_the_machine():
    done = subprocess.run([NODE, str(HARNESS)], capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    sources = json.loads(done.stdout.strip().splitlines()[-1])
    assert sources == {"verified": "public", "community": "community", "heuristic": "heuristic", "custom": "custom",
                       "local": "secret", "a-tier-added-later": "secret"}
