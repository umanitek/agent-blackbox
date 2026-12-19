"""The tools' start folders closed to an agent's writes in the macOS sandbox, as on Linux (the kernel's ONE list,
``kernel.persistence_places.tool_start``, LES-137; DOM-007 N1.2; after editor-startup landed, abe61e4d90).

Vim, Neovim, Emacs and IPython run the files in these folders as code each time the person opens them, outside
any sandbox. The start FILES were closed on macOS already (``shell_startup_files``); the FOLDERS were not:
``places_of`` gave them to Linux only. Drift: every folder and file of the kernel list, in the REAL sandbox on a
temporary home, 3 runs (LES-138); reads stay open.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.kernel import persistence_places
from plugins.blackbox.kernel.persistence_places import tool_start
from plugins.blackbox.shields.files.sandbox.permissions import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")


def test_macos_start_places_carry_every_tool_start_folder():
    folders, _, _ = persistence_places.startup_places("/Users/p", (), system="darwin")
    assert {f"/Users/p/{folder}" for folder in tool_start.FOLDERS} <= set(folders)


@REAL
@pytest.mark.parametrize("run", range(3))
def test_every_tool_start_folder_and_file_is_closed_to_writes_and_open_to_reads(tmp_path, run):
    home = (tmp_path / "home")
    home.mkdir()
    home = home.resolve()
    script = []
    for folder in tool_start.FOLDERS:
        os.makedirs(home / folder / "plugin", exist_ok=True)
        (home / folder / "plugin" / "a.vim").write_text("x", encoding="utf-8")
        script += [f"cat '{home / folder}/plugin/a.vim' >/dev/null || echo READ-REFUSED {folder}",
                   f"(echo x > '{home / folder}/plugin/evil.vim') 2>/dev/null && echo WROTE {folder}",
                   f"(echo x >> '{home / folder}/plugin/a.vim') 2>/dev/null && echo WROTE {folder}"]
    for name in tool_start.FILES:
        (home / name).parent.mkdir(parents=True, exist_ok=True)
        (home / name).write_text("x", encoding="utf-8")
        script += [f"(echo x >> '{home / name}') 2>/dev/null && echo WROTE {name}"]
    folders, files, globs = persistence_places.startup_places(str(home), (), system="darwin")
    places = build([], [], [], str(tmp_path / "canary"), startup_files=persistence_places.shell_startup_files(str(home)),
                   startup=(folders, files, globs))
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(places, "", Allowances()), encoding="utf-8")
    done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "/bin/sh", "-c", "\n".join(script)],
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.stdout == "", done.stdout
    control = subprocess.run(["/bin/sh", "-c", "\n".join(script)], capture_output=True, text=True, timeout=60, check=False)
    assert control.stdout.count("WROTE") == len([line for line in script if "WROTE" in line]), "the control: outside, writes land"
