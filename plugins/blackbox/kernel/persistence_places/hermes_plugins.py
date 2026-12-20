"""Where Hermes loads plugin code from: closed to an agent's writes by the hooks and the sandbox.

WHY (security finding, LOOP-002 cycle 62; map N4/N5, run later; CWE-829 / CWE-94): Hermes imports
the folders under ``<hermes>/plugins`` at its next start, outside any sandbox and in the same process
as Blackbox. Its model-provider loader imports EVERY folder under ``plugins/model-providers`` (and
flat plugins declaring ``kind: model-provider``) with no enabled check, and re-scans on change; a
user plugin the person enabled runs too. So a file an agent writes there is code that runs later,
unsandboxed, like a LaunchAgent. The ONE list (LES-137): the hook judgement reads it through
``persistence_places.hook_places`` and the sandbox through its policy's own places.

Usage::

    folders()   # ["/Users/me/.hermes/plugins", "/Users/me/.hermes/profiles/work/plugins", …]
    globs()     # ["/Users/me/.hermes/profiles/*/plugins"]: a new profile's plugins folder, never created
"""

from __future__ import annotations

import glob
import os

from .. import constants


def folders() -> list[str]:
    """The plugin folders of the Hermes root, of the profile in use and of every existing profile."""
    root, home = str(constants.hermes_root()), str(constants.hermes_home())
    profiles = sorted(glob.glob(os.path.join(glob.escape(root), "profiles", "*", "plugins")))
    return list(dict.fromkeys([os.path.join(root, "plugins"), os.path.join(home, "plugins"), *profiles]))


def globs() -> list[str]:
    """Each profile's plugin folder, existing or not (one path part: the sandbox's globs never cross a ``/``)."""
    return [os.path.join(str(constants.hermes_root()), "profiles", "*", "plugins")]
