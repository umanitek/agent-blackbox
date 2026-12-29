"""Copies of the plugin built exactly as an install builds them for one operating system, for the tests that prove an
installed copy works (``test_blackbox_sdk_installed_layouts``, ``test_blackbox_cross_os_imports``).

Usage::

    from tests.plugins._blackbox_install_layout import SYSTEMS, install_copy
    for system in SYSTEMS:
        install_copy(PLUGIN, tmp_path / system / "plugins" / "blackbox", system)

The copy leaves out what ``blackbox attach`` (``attach.plugin_copy._copy_ignore``) and the installer's plugin refresh
leave out: caches, ``tests`` folders, and every ``platform`` folder entry of another OS (``kernel.os_layout``).
"""

from __future__ import annotations

import shutil
from pathlib import Path

from plugins.blackbox.attach import plugin_copy
from plugins.blackbox.kernel import os_layout

#: ``sys.platform`` of each operating system an install is built for.
SYSTEMS = ("linux", "darwin", "win32")


def copy_ignore(sys_platform: str):
    """``plugin_copy._copy_ignore`` for *sys_platform*: the same exclusions, with that OS's ``platform`` entries kept."""
    def ignore(folder: str, names: list[str]) -> list[str]:
        skipped = [n for n in names if n in plugin_copy._COPY_EXCLUDE_DIRS or n.endswith(plugin_copy._COPY_EXCLUDE_SUFFIXES)]
        return skipped + [n for n in os_layout.other_os_entries(folder, names, sys_platform) if n not in skipped]

    return ignore


def install_copy(src: Path, dest: Path, sys_platform: str) -> None:
    """*src* copied to *dest* as an install on *sys_platform* copies the plugin."""
    shutil.copytree(src, dest, ignore=copy_ignore(sys_platform))
