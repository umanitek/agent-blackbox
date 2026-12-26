"""Which Pythons can run the hook runner's local judgement — the ones the hook launcher names first.

The runner itself needs only the standard library, but its local judgement (``protect/judge_here``,
used while the dashboard does not answer) loads the plugin, which reads ``config.yaml`` through
``kernel.yaml_files``. A Python that cannot import that YAML library judges on the DEFAULTS — not
the person's mode, not their protected paths — so a call Block mode refuses is passed.

``sys.executable`` is not always such a Python: an engine may run a bare interpreter with its
libraries supplied from outside it (a path setting, a resolved virtual-environment link), and a
hook starts without that. :func:`judgement_pythons` therefore answers, in order, the Pythons proven
(by running them, isolated, ``-I``) to import a YAML library config can be read with
(``yaml_files.YAML_MODULES``, in the same order): ``sys.executable``, the interpreter of the
virtual environment that holds this process's library, then that of every virtual environment
whose library folder (``site-packages``) is on this process's path.

WHY the path too: on a bundled engine Hermes's own ``hermes_yaml`` is a module in Hermes's source
folder, reached only through a path setting, while the engine's virtual environment (on the path
as a site folder) holds PyYAML, the library the plugin falls back to (FIX-0557).

Usage::

    for python in judgement_pythons():   # absolute paths, best first; may be empty
        ...
"""

from __future__ import annotations

import functools
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Optional

from ..kernel import yaml_files

#: The marker file every virtual environment has at its root (PEP 405).
VENV_MARKER = "pyvenv.cfg"
#: The path entries an installed library lives in; only these are walked up to a virtual environment.
SITE_FOLDERS = frozenset({"site-packages", "dist-packages"})
#: How long one interpreter may take to prove it imports the library.
PROBE_SECONDS = 10.0


def judgement_pythons() -> list[str]:
    """The Pythons that import the YAML library this process reads config with, best first.

    Empty when no candidate does, or when this process has no YAML library itself (nothing to
    prove). Cached for the process: a hook-watch look rewrites the launcher often."""
    library = _library()
    if library is None:
        return []
    sites = [entry for entry in sys.path if Path(entry).name in SITE_FOLDERS]
    holders = [python for python in (_venv_python(library.__file__ or ""), *map(_venv_python, sites)) if python]
    return list(_proven((sys.executable, *holders), _modules()))


def _library() -> Optional[ModuleType]:
    return yaml_files.yaml


def _modules() -> tuple[str, ...]:
    return yaml_files.YAML_MODULES


@functools.lru_cache(maxsize=8)
def _proven(candidates: tuple[str, ...], modules: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(python for python in dict.fromkeys(candidates) if _imports(python, modules))


def _venv_python(location: str) -> Optional[str]:
    """The interpreter of the virtual environment *location* (a file or folder) is inside, or None.

    WHY the path is not resolved: an engine reached through a stable link must stay reached
    through it, so the launcher keeps working when what the link points at is replaced."""
    if not location:
        return None
    path = Path(location)
    for folder in (path, *path.parents):
        if (folder / VENV_MARKER).is_file():
            python = folder / "bin" / "python3"
            return str(python) if python.is_file() else None
    return None


def _imports(python: str, modules: tuple[str, ...]) -> bool:
    """Whether *python*, isolated, imports any of *modules* (the first that imports counts)."""
    probe = ("import importlib, sys\nfor name in sys.argv[1:]:\n    try:\n        importlib.import_module(name)\n"
             "    except ImportError:\n        continue\n    sys.exit(0)\nsys.exit(1)\n")
    try:
        done = subprocess.run([python, "-I", "-c", probe, *modules], capture_output=True,
                              timeout=PROBE_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


def resolved(pythons: list[str]) -> list[str]:
    """*pythons* as the interpreters the hook launcher runs and the sender check believes: each one's real
    path (a virtual environment's ``bin/python3`` resolves to its base interpreter), executable, and
    with no :data:`VENV_MARKER` in its folder or the one above it (where Python looks for one).

    WHY (review of FIX-0935, proven with real processes): a virtual environment's interpreter runs
    the ``.pth`` files of its library folder even under ``-I``, and its ``pyvenv.cfg`` ``home=`` can
    point the standard library at any folder, so code of anyone's runs inside a process that looks
    like the runner. A base interpreter run as ``-I -S`` reads neither; what the judgement needs from
    the environment's library comes in through :func:`library_folders`, as plain path entries."""
    out: list[str] = []
    for python in pythons:
        real = os.path.realpath(python)
        if os.access(real, os.X_OK) and not in_an_environment(real):
            out.append(real)
    return list(dict.fromkeys(out))


def in_an_environment(python: str) -> bool:
    """Whether a :data:`VENV_MARKER` lies in *python*'s folder or the one above it, where Python looks for one."""
    folder = os.path.dirname(python)
    return any(os.path.isfile(os.path.join(place, VENV_MARKER)) for place in (folder, os.path.dirname(folder)))


def library_folders() -> list[str]:
    """The folders the config library needs, as this process reaches them: the folder of the YAML
    module (its ``site-packages``, or the folder of a lone module such as ``hermes_yaml``) and this
    process's library folders (what that module imports in turn, e.g. PyYAML). The runner puts them
    on its path by hand, which runs none of their ``.pth`` files (``-S`` keeps ``site`` off).
    Empty without a YAML library."""
    library = _library()
    location = Path(getattr(library, "__file__", "") or "") if library is not None else None
    if location is None or not location.name:
        return []
    root = str(location.parent.parent if location.name == "__init__.py" else location.parent)
    return list(dict.fromkeys([root, *(entry for entry in sys.path if Path(entry).name in SITE_FOLDERS)]))
