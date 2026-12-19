"""The keychain search list and default keychain stay closed to writes from inside the agent sandbox
(DOM-007 N8.2; ``platform/macos/credentials/keychain_settings.py``; the mirror of the hook rule).

REAL Seatbelt, 3 runs (LES-138), on a temp HOME so the person's own security preferences are never
touched: the profile is rendered for that HOME, and writing, replacing or linking onto its
com.apple.security.plist is refused inside and allowed outside (the control). Reading it still works.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import credentials, profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
#: Inside: try to write the file, to replace it by a rename, and to read it.
PROBE = """import os, sys
target = sys.argv[1]
out = []
for name, act in (("write", lambda: open(target, "a", encoding="utf-8").close()),
                  ("rename", lambda: (open(target + ".new", "w", encoding="utf-8").close(), os.replace(target + ".new", target))),
                  ("read", lambda: open(target, encoding="utf-8").read())):
    try:
        act(); out.append(name + ":ok")
    except OSError as error:
        out.append(f"{name}:{error.errno}")
print(" ".join(out))
"""


@REAL
@pytest.mark.parametrize("run", range(3))
def test_the_keychain_settings_file_is_refused_to_writes_inside(tmp_path, monkeypatch, run):
    home = (tmp_path / "home").resolve()
    target = home / credentials.KEYCHAIN_SETTINGS_FILE
    target.parent.mkdir(parents=True)
    target.write_text("<plist/>", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    inside = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), sys.executable, "-I", "-c", PROBE, str(target)],
                            capture_output=True, text=True, timeout=60, check=True).stdout.split()
    outside = subprocess.run([sys.executable, "-I", "-c", PROBE, str(target)], capture_output=True, text=True, timeout=60,
                             check=True).stdout.split()
    assert outside == ["write:ok", "rename:ok", "read:ok"], "the control"
    assert inside == ["write:1", "rename:1", "read:ok"]
