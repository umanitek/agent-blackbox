"""The opt-in per-agent "may not mount disk images or network shares" switch (DOM-007 N27, M-S-83;
``platform/macos/devices/mounts.py``).

On the founder's Mac nothing is attached (every route is refused; anything a broken rule let through is
detached at once): real Seatbelt, 3 runs. LIVE (BLACKBOX_LIVE_PROBES=1, a macOS VM): the default profile
attaches (the control), detached at once.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

HDIUTIL = "/usr/bin/hdiutil"
REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(HDIUTIL, os.X_OK), reason="a real Seatbelt sandbox needs macOS")
LIVE = pytest.mark.skipif(sys.platform != "darwin" or os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="mounts a disk image: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")
BLOCKED = Allowances(refused=frozenset({"mounts"}))


def _profile(tmp_path, allowances: Allowances):
    profile = tmp_path / f"agent-{len(allowances.refused)}.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", allowances), encoding="utf-8")
    return profile


def _image(tmp_path):
    image = tmp_path / "img.dmg"
    subprocess.run([HDIUTIL, "create", "-quiet", "-size", "1m", "-fs", "HFS+", "-volname", "bbtest", str(image)], check=True, timeout=120)
    return image


def test_the_switch_is_opt_in_and_says_what_it_breaks():
    assert "mounts" not in permissions.allowances(permissions.Settings(), "claude-code").refused
    assert "create-dmg" in permissions.BY_ID["mounts"].when_blocked and "made" in permissions.BY_ID["mounts"].when_blocked


def _attached(image) -> bool:
    return str(image) in subprocess.run([HDIUTIL, "info"], capture_output=True, text=True, timeout=60, check=False).stdout


def _detach_all(image) -> None:
    """Detach every disk of *image* (a test never leaves a disk attached): in ``hdiutil info`` the first
    ``/dev/disk`` line of an image's block is its whole disk."""
    info = subprocess.run([HDIUTIL, "info"], capture_output=True, text=True, timeout=60, check=False).stdout
    for block in info.split("=" * 48):
        disks = [line.split()[0] for line in block.splitlines() if line.startswith("/dev/disk")]
        if str(image) in block and disks:
            subprocess.run([HDIUTIL, "detach", "-quiet", "-force", disks[0]], timeout=60, check=False)


@REAL
@pytest.mark.parametrize("run", range(3))
def test_blocked_nothing_is_attached_by_any_route(tmp_path, run):
    """The review of 05bc294909: with file-mount alone, -nobrowse mounted in /Volumes and -nomount attached,
    because the system's daemons do it for the caller outside its sandbox."""
    image = _image(tmp_path)
    profile = _profile(tmp_path, BLOCKED)
    routes = ([HDIUTIL, "attach", "-nobrowse", str(image)], [HDIUTIL, "attach", "-nomount", str(image)],
              ["/usr/sbin/diskutil", "image", "attach", "--noMount", str(image)],
              [HDIUTIL, "attach", "-nobrowse", "-mountpoint", str(tmp_path / "mnt"), str(image)])
    try:
        for route in routes:
            subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), *route], capture_output=True, timeout=120, check=False)
            assert not _attached(image), route
    finally:
        _detach_all(image)


@LIVE
def test_live_the_default_profile_mounts(tmp_path):
    image = _image(tmp_path)
    subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(_profile(tmp_path, Allowances())), HDIUTIL, "attach", "-nobrowse",
                    str(image)], capture_output=True, timeout=120, check=False)
    try:
        assert _attached(image), "the control: allowed, the agent attaches (and the daemon mounts in /Volumes)"
    finally:
        _detach_all(image)
