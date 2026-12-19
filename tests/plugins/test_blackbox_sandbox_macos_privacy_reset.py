"""No reset of the person's privacy permissions from inside the macOS agent sandbox (DOM-007 N23 / N11.8; LOOP-007
cycle 10).

``tccutil reset <service> [bundle]`` needs no administrator for the person's own privacy database: it wipes what
they allowed or refused, every app asks again, and a refusal they made is gone. Measured on macOS 27.2.1
(2026-12-14): ``tccutil`` refuses to run in ANY sandbox by itself ("Operation not permitted from sandbox", exit 77,
even under a bare ``(allow default)`` profile), so the agent profile needs no rule of its own. This file holds that
behaviour (a macOS that drops it fails here) without resetting anything on the founder's Mac (LES-120): bare
``tccutil`` only prints its usage.

Residual (stated, VM): a program calling TCC.framework's reset itself through ``tccd``. LIVE (BLACKBOX_LIVE_PROBES=1,
a macOS VM): a real reset of a grant that holds nothing (Chess's camera) is refused inside and works outside.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

TCCUTIL = "/usr/bin/tccutil"
REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(TCCUTIL, os.X_OK), reason="a real Seatbelt sandbox needs macOS")
LIVE = pytest.mark.skipif(sys.platform != "darwin" or os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="a real privacy reset: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")


def _profile(tmp_path):
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    return profile


@REAL
@pytest.mark.parametrize("run", range(3))
def test_tccutil_refuses_to_run_inside_the_agent_sandbox(tmp_path, run):
    inside = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(_profile(tmp_path)), TCCUTIL], capture_output=True, text=True,
                            timeout=30, check=False)
    assert inside.returncode != 0 and "not permitted from sandbox" in inside.stdout + inside.stderr
    outside = subprocess.run([TCCUTIL], capture_output=True, text=True, timeout=30, check=False)
    assert "Usage" in outside.stdout + outside.stderr, "the control: outside, bare tccutil prints its usage"


@LIVE
def test_live_a_real_reset_is_refused_inside(tmp_path):
    words = [TCCUTIL, "reset", "Camera", "com.apple.Chess"]   # a grant that holds nothing
    for _ in range(3):
        inside = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(_profile(tmp_path)), *words], capture_output=True,
                                text=True, timeout=30, check=False)
        assert inside.returncode != 0 and "Successfully" not in inside.stdout
    assert "Successfully" in subprocess.run(words, capture_output=True, text=True, timeout=30, check=False).stdout
