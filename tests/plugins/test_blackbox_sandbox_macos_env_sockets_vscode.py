"""The launcher closes the session servers the agent's own environment names: VS Code's IPC and git sockets (LOOP-001 cycle 33; gaps G30.1
and G30.2; ``platform/macos/launch/env_sockets.py``). One of three files split out of
``test_blackbox_sandbox_macos_env_sockets.py`` (a pure move: it ran past the runner's 300 s per-file cap). Every case
runs the REAL launcher, with an outside control (LES-165) and 3 runs (LES-138).
"""

from __future__ import annotations

import pytest

from tests.plugins._macos_env_sockets import REAL, check_named_socket


@REAL
@pytest.mark.parametrize("variable", ["VSCODE_IPC_HOOK_CLI", "VSCODE_GIT_IPC_HANDLE"])
@pytest.mark.parametrize("ports", [False, True], ids=["plain", "local-ports-blocked"])
def test_a_socket_the_agent_s_environment_names_is_refused_inside_and_open_outside(tmp_path, variable, ports):
    check_named_socket(tmp_path, variable, ports)
