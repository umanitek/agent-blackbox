"""Hermes' saved plugin catalogue: the file that says which plugins Hermes may not load.

Hermes keeps the last plugin catalogue it fetched in ``<hermes home>/cache/plugin-catalog.json`` and,
at each start, does not load a plugin that file lists as removed, whatever the file's age. So the file
decides whether Blackbox runs in Hermes, and an agent may read it but never change it. The ONE list
(LES-137): the hook judgement reads it through ``detection.paths.guard_places`` and the agent sandbox
through ``shields.files.sandbox.own_places``. Hermes refreshes the file from its own process, which is
neither judged by the hooks nor inside the sandbox. The list that ships with Hermes' code
(``plugin-catalog/removed.yaml``) lies in Hermes' install, kept by :mod:`.installs`.

Usage::

    files()             # ["/Users/me/.hermes/cache/plugin-catalog.json", "…/profiles/work/cache/plugin-catalog.json"]
    globs()             # ["/Users/me/.hermes/profiles/*/cache/plugin-catalog.json"]: a profile made later
    saved_in(home)      # the file of one Hermes home
"""

from __future__ import annotations

import glob
import os

from .. import constants

#: Where a Hermes home keeps it (Hermes: ``hermes_cli.plugin_catalog``; no setting moves it).
SAVED_CATALOG = os.path.join("cache", "plugin-catalog.json")


def saved_in(home: str) -> str:
    """The saved catalogue of the Hermes home *home*."""
    return os.path.join(home, SAVED_CATALOG)


def files() -> list[str]:
    """The saved catalogue of the Hermes root, of the profile in use and of every existing profile,
    whether or not the file is there yet."""
    root, home = str(constants.hermes_root()), str(constants.hermes_home())
    profiles = sorted(path for path in glob.glob(os.path.join(glob.escape(root), "profiles", "*")) if os.path.isdir(path))
    return list(dict.fromkeys(saved_in(one) for one in (root, home, *profiles)))


def globs() -> list[str]:
    """Every profile's saved catalogue, the profile existing or not (``*`` is one folder name)."""
    return [saved_in(os.path.join(str(constants.hermes_root()), "profiles", "*"))]


__all__ = ["SAVED_CATALOG", "files", "globs", "saved_in"]
