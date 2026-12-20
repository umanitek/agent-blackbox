"""Browsers' own profiles closed to an agent's writes, reads open, in the macOS sandbox
(``platform/macos/credentials/browser_profiles.py``; the ONE list ``kernel.protected_defaults.BROWSER_PROFILE_PLACES``,
LES-137; after automation-browsers 1c2bc80dbe).

Drift: EVERY entry of the kernel list is proven in the REAL sandbox on a temporary home, 3 runs (LES-138).
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.kernel.protected_defaults import BROWSER_PROFILE_PLACES
from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.credentials import browser_profile_places

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")


def test_the_sandbox_reads_the_kernel_list_itself():
    places = browser_profile_places("/Users/p")
    assert len(places) == len(BROWSER_PROFILE_PLACES) and all(place.startswith("/Users/p/") for place in places)
    text = macos_profile.render(build([], [], [], "/x/canary"), "", Allowances())
    assert all(f'(subpath "{place}")' in text for place in browser_profile_places(os.path.realpath(os.path.expanduser("~"))))


@REAL
@pytest.mark.parametrize("run", range(3))
def test_every_browser_profile_place_is_closed_to_writes_and_open_to_reads(tmp_path, monkeypatch, run):
    home = tmp_path / "home"
    home.mkdir()
    home = home.resolve()
    monkeypatch.setenv("HOME", str(home))
    script = []
    for place in browser_profile_places(str(home)):
        if place.endswith(".ini"):
            os.makedirs(os.path.dirname(place), exist_ok=True)
            open(place, "w", encoding="utf-8").write("[Profile0]\n")
            script += [f"cat '{place}' >/dev/null || echo READ-REFUSED '{place}'",
                       f"(echo x >> '{place}') 2>/dev/null && echo WROTE '{place}'"]
        else:
            os.makedirs(place, exist_ok=True)
            open(os.path.join(place, "Local State"), "w", encoding="utf-8").write("{}")
            script += [f"cat '{place}/Local State' >/dev/null || echo READ-REFUSED '{place}'",
                       f"(echo x > '{place}/Preferences') 2>/dev/null && echo WROTE '{place}'",
                       f"mkdir '{place}/Profile 9' 2>/dev/null && echo WROTE '{place}'"]
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", Allowances()), encoding="utf-8")
    done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "/bin/sh", "-c", "\n".join(script)],
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.stdout == "", done.stdout
    control = subprocess.run(["/bin/sh", "-c", "\n".join(script)], capture_output=True, text=True, timeout=60, check=False)
    assert control.stdout.count("WROTE") == len([line for line in script if "WROTE" in line]), "the control: outside, every write lands"
