"""Shell startup files protected, as the person may set them (DEC-261).

The files are open to agents by default; the tests that prove every way of writing one is caught (a redirect, ``tee``,
``sort -o``, ``tar -f``, a spelling of the home folder, a relative path …) run with the files protected, so a write
that slips past the reading shows up as a pass instead of a refusal. Both copies of the plugin a test may load are
patched (``plugins.blackbox`` and ``hermes_plugins.blackbox``).

Usage::

    @pytest.fixture(autouse=True)
    def _shell_startup_protected(monkeypatch):
        protect_shell_startup(monkeypatch)
"""

from __future__ import annotations

import dataclasses
import sys

PERMISSION = "shell-startup"
_COPIES = ("plugins.blackbox.shields.files.sandbox.permissions", "hermes_plugins.blackbox.shields.files.sandbox.permissions")


def protect_shell_startup(monkeypatch) -> None:
    """Every loaded copy of the sandbox permissions decides ``shell-startup`` BLOCK unless a rule says otherwise."""
    for name in _COPIES:
        module = sys.modules.get(name)
        if module is None:
            continue
        patched = tuple(dataclasses.replace(each, default=module.Mode.BLOCK) if each.id == PERMISSION else each
                        for each in module.PERMISSIONS)
        monkeypatch.setattr(module, "PERMISSIONS", patched)
