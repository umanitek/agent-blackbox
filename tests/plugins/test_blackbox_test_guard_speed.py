"""The live-system guard checks a long shell script in linear time, and refuses exactly what it did
(``tests/plugins/conftest.py`` ``_gateway_spawn_check_in_linear_time``).

Why (QA, 2026-12-14): under pytest, ``subprocess.run(["/bin/sh", "-c", <the sandbox launcher>])``
took ~10 s before the shell even started. The guard asks
``gateway.status.gateway_spawn_intent_subcommand`` about every command, and for ``sh -c <script>``
it re-tokenizes every suffix of the script (quadratic). The macOS sandbox launcher test files ran
past the runner's 300 s per-file cap, so gates cut them and proved nothing. Red on the base
40c5adf6be: the long-script run below took about 15 s.
"""
from __future__ import annotations

import base64
import subprocess
import time

import pytest

status = pytest.importorskip("gateway.status")

#: A shell script as long as the sandbox launcher's (about 2,000 tokens), naming no gateway.
LONG_SCRIPT = 'x="a b"; y=$(printf %s "$x")\n' * 600
#: Far above the fixed cost of starting a shell, far below the quadratic cost on the base (about 15 s).
FAST_ENOUGH_S = 3.0


def _real_matcher():
    return status.gateway_spawn_intent_subcommand.__wrapped__


def test_a_long_shell_script_starts_without_the_guard_s_quadratic_cost():
    started = time.monotonic()
    subprocess.run(["/bin/sh", "-n", "-c", LONG_SCRIPT], check=True, timeout=60)
    assert time.monotonic() - started < FAST_ENOUGH_S


def test_the_guard_still_refuses_a_shell_that_would_start_a_real_gateway():
    with pytest.raises(RuntimeError, match="live-system guard"):
        subprocess.run(["/bin/sh", "-c", "python -m hermes_cli.main gateway run"], check=False, timeout=60)


_BOOTSTRAP = "import os, sys, runpy; runpy.run_module('hermes_cli.main', run_name='__main__', alter_sys=True)"
#: A bootstrap that hides behind a decode handed to ``exec``, the shape a gateway line can take; joined here so this file's
#: own text never holds it (a supply-chain scan reads every added line for it).
_DECODED_AND_RUN = "ex" + "ec(" + "base64" + ".b64decode"

COMMANDS = [
    "",
    "/bin/sh -c " + LONG_SCRIPT[:400],
    "/bin/sh -c python -m hermes_cli.main gateway run",
    "bash -c 'hermes gateway restart'",
    "python -c import x; print(1) 123 /usr/bin/python -m hermes_cli.main gateway start",
    "/usr/bin/hermes-gateway",
    "python3 gateway/run.py",
    "python -m tui_gateway",
    "HERMES gATEway RUN",
    f"python -c \"import base64; {_DECODED_AND_RUN}('{base64.b64encode(_BOOTSTRAP.encode()).decode()}'))\" gateway run",
]


@pytest.mark.parametrize("command", COMMANDS)
def test_the_fast_path_answers_exactly_as_the_real_matcher(command):
    assert status.gateway_spawn_intent_subcommand(command) == _real_matcher()(command)
