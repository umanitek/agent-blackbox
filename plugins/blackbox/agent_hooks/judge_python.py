"""Which Pythons can run the hook runner's local judgement — the ones the hook launcher names first.

The runner itself needs only the standard library, but its local judgement (``protect/judge_here``,
used while the dashboard does not answer) loads the plugin, which reads ``config.yaml`` through
``kernel.yaml_files``. A Python that cannot import that YAML library judges on the DEFAULTS — not
the person's mode, not their protected paths — so a call Block mode refuses is passed.

``sys.executable`` is not always such a Python: an engine may run a bare interpreter with its
libraries supplied from outside it (a path setting, a resolved virtual-environment link), and a
hook starts without that. :func:`judgement_pythons` therefore answers, in order, the Pythons proven
(by running them, isolated, ``-I``) to import the same YAML library this process uses:
``sys.executable`` and the interpreter of the virtual environment that holds the library.

Usage::

    for python in judgement_pythons():   # absolute paths, best first; may be empty
        ...
"""

from __future__ import annotations

import functools
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Optional

from ..kernel import yaml_files

#: The marker file every virtual environment has at its root (PEP 405).
VENV_MARKER = "pyvenv.cfg"
#: How long one interpreter may take to prove it imports the library.
PROBE_SECONDS = 10.0


def judgement_pythons() -> list[str]:
    """The Pythons that import the YAML library this process reads config with, best first.

    Empty when no candidate does, or when this process has no YAML library itself (nothing to
    prove). Cached for the process: a hook-watch look rewrites the launcher often."""
    return list(_proven(sys.executable, _library()))


def _library() -> Optional[ModuleType]:
    return yaml_files.yaml


@functools.lru_cache(maxsize=8)
def _proven(executable: str, library: Optional[ModuleType]) -> tuple[str, ...]:
    if library is None:
        return ()
    candidates = [executable]
    holder = _venv_python(library)
    if holder:
        candidates.append(holder)
    return tuple(python for python in dict.fromkeys(candidates) if _imports(python, library.__name__))


def _venv_python(library: ModuleType) -> Optional[str]:
    """The interpreter of the virtual environment *library* is installed in, or None.

    WHY the path is not resolved: an engine reached through a stable link must stay reached
    through it, so the launcher keeps working when what the link points at is replaced."""
    origin = getattr(library, "__file__", None)
    if not origin:
        return None
    for folder in Path(origin).parents:
        if (folder / VENV_MARKER).is_file():
            python = folder / "bin" / "python3"
            return str(python) if python.is_file() else None
    return None


def _imports(python: str, module: str) -> bool:
    try:
        done = subprocess.run([python, "-I", "-c", f"import {module}"], capture_output=True,
                              timeout=PROBE_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0
