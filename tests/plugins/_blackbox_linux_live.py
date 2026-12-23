"""The gate every real-kernel Linux sandbox test shares: a launcher, unprivileged user namespaces, and the flag that
turns a skip into a failure (LES-257, security review §J4).

``BLACKBOX_REQUIRE_SANDBOX_LIVE=1`` makes a test that can not run fail instead of skip. It is its own flag (not the
helper's ``BLACKBOX_REQUIRE_NETNS``) so a live sandbox run names exactly what it proved. ``BLACKBOX_SANDBOX`` names a
built launcher; the installed one (``profile.SANDBOX``) is the default. WHY these files run directly on a disposable
Linux bench (``BLACKBOX_REQUIRE_SANDBOX_LIVE=1 BLACKBOX_SANDBOX=… python -m pytest``): ``scripts/run_tests.sh`` starts
tests under ``env -i``, so neither variable reaches them there (LES-302); under the runner they run only where the
launcher is installed.

Usage::

    from tests.plugins._blackbox_linux_live import live_launcher
    launcher = live_launcher()   # the path, or a skip (a failure under the flag)
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.platform.linux import profile

FLAG = "BLACKBOX_REQUIRE_SANDBOX_LIVE"


def cannot_run(why: str) -> None:
    if os.environ.get(FLAG) == "1":
        pytest.fail(f"{FLAG}=1, and this real-kernel sandbox test can not run: {why}")
    pytest.skip(why)


def live_launcher() -> str:
    """The launcher to run, once this machine can run it (see the module doc)."""
    launcher = os.environ.get("BLACKBOX_SANDBOX") or profile.SANDBOX
    if not sys.platform.startswith("linux"):
        cannot_run("the Linux launcher runs only on Linux")
    if not os.access(launcher, os.X_OK):
        cannot_run(f"no launcher at {launcher} (set BLACKBOX_SANDBOX to a built blackbox-sandbox)")
    answer = json.loads(subprocess.run([launcher, "probe"], capture_output=True, text=True, timeout=60, check=False).stdout or "{}")
    if answer.get("userns") is not True:
        cannot_run(f"no unprivileged user namespaces here ({answer.get('why')})")
    return launcher
