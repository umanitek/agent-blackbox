"""SwiftPM inside the macOS agent sandbox (BB-078, the live round M7: ``swift package resolve`` failed 3/3, its own
nested sandbox refused by macOS). The sandbox's ``swift`` stand-in (``platform/macos/tools.py``), first on the sandboxed
PATH, adds SwiftPM's ``--disable-sandbox`` to the commands that build; Blackbox's sandbox still applies.

Real Seatbelt with the real toolchain: a fresh package resolves and builds through the stand-in; the control, plain
``swift``, fails with SwiftPM's nested sandbox refused.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile, tools

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(tools.SWIFT, os.X_OK) or not shutil.which("xcrun"),
                          reason="a real Seatbelt sandbox and a Swift toolchain need macOS")


def test_the_stand_in_adds_the_flag_only_to_swiftpms_commands(tmp_path):
    folder = tmp_path / "launchers"
    tools.refresh_tools(str(folder))
    stand_in = folder / tools.TOOLS_FOLDER / "swift"
    if not os.path.exists(tools.SWIFT):
        pytest.skip("no swift here")
    fake = tmp_path / "echo-swift"
    fake.write_text('#!/bin/sh\necho "$@"\n', encoding="utf-8")
    fake.chmod(0o755)
    text = stand_in.read_text(encoding="utf-8").replace(tools.SWIFT, str(fake))
    for words, said in ((["build", "-c", "release"], "build --disable-sandbox -c release"),
                        (["package", "resolve"], "package --disable-sandbox resolve"),
                        (["test"], "test --disable-sandbox"), (["script.swift"], "script.swift"), (["--version"], "--version")):
        assert subprocess.run(["/bin/sh", "-c", text, "swift", *words], capture_output=True, text=True, timeout=30,
                              check=True).stdout.strip() == said


@REAL
def test_a_package_resolves_and_builds_inside_the_sandbox_through_the_stand_in(tmp_path):
    folder = tmp_path / "launchers"
    tools.refresh_tools(str(folder))
    package = tmp_path / "pkg"
    package.mkdir()
    subprocess.run([tools.SWIFT, "package", "init", "--type", "library", "--name", "Demo"], cwd=package, capture_output=True,
                   timeout=120, check=True)
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    env = {**os.environ, "PATH": f"{folder / tools.TOOLS_FOLDER}:{os.environ.get('PATH', '/usr/bin:/bin')}"}

    def inside(*words: str) -> subprocess.CompletedProcess:
        return subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "swift", *words], cwd=package, env=env,
                              capture_output=True, text=True, timeout=600, check=False)

    control = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), tools.SWIFT, "package", "resolve"], cwd=package,
                             capture_output=True, text=True, timeout=300, check=False)
    assert control.returncode != 0 and "sandbox_apply" in control.stdout + control.stderr, "the control: BB-078 as seen on the test VM"
    for _ in range(3):   # LES-138
        assert inside("package", "resolve").returncode == 0
    done = inside("build")
    assert done.returncode == 0 and "Build complete" in done.stdout + done.stderr, done.stderr[-400:]
