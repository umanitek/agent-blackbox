"""Strict home on macOS (DEC-212; LOOP-007, DOM-007 N1.1 / N1.2 / N8): the opt-in per-agent switch that
closes the home folder by default instead of by list. Entry of the ``home`` sub-package (Facade over
:mod:`.places`).

The agent attack: lists of home files keep missing one more (a tool's settings that run code, another
project, a sign-in, a history). With the sandbox permission ``home-files`` blocked for an agent:
- WRITES anywhere in the home folder are refused, then re-opened only for the folder the agent started
  in (added by the launcher, ``launch/strict_home.py``), the caches tools write (:data:`.places.WRITABLE`)
  and the agent's OWN folders (:func:`.places.own_folders`);
- READS of the hidden entries directly in the home folder are refused, then re-opened only for a
  measured list (:data:`.places.READABLE`: git, shells, ssh's config, language tools), with the secrets
  inside re-opened folders closed again (:data:`.places.RESEALED`). Normal (not hidden) files stay
  readable. Other agents' folders stay closed (per-agent narrowing);
- the tool sign-ins (``kernel.protected_defaults.HOME_SIGN_INS``: gh, docker, npm, .netrc) open only while
  ``tool-sign-ins`` is allowed for the agent, asked for once on the first refusal.
Every rule here comes before the permission lines and the never-list, so their refusals still win
(last match wins). WHY only ``file-read-data`` and ``file-read-xattr``: a refusal naming a narrower
operation beats a broader allow whatever the order (LES-262), and a refused ``stat`` broke uv; a
deny and its re-opening name exactly the same operations.

Measured on macOS 27.2.1 (2026-12-14): git (clone, commit), python, venv, pip, uv, multiprocessing, npm
install, cargo build, cc/make, curl https, ssh -G and claude/codex --version work; about 1-2 ms per
command. Real agent runs (token refresh, MCP servers, updates), a browser and Docker's daemon are
proven on a VM before it can become the default (the founder's word).

Usage::

    home_lines(allowances, home)   # [] unless "home-files" is refused
"""

from __future__ import annotations

from ....permissions import Allowances
from .places import (PERMISSION, PROJECT_MARK, READ_OPS, READABLE, RESEALED, SIGN_INS, WRITABLE, WRITE_OPS, home_lines,
                     own_folders)
from .shell_startup import SHELL_STARTUP_PERMISSION, without_shell_startup

__all__ = [
                     "PERMISSION",
                     "PROJECT_MARK",
                     "READABLE",
                     "READ_OPS",
                     "RESEALED",
                     "SHELL_STARTUP_PERMISSION",
                     "SIGN_INS",
                     "WRITABLE",
                     "WRITE_OPS",
                     "Allowances",
                     "home_lines",
                     "own_folders",
                     "without_shell_startup",
]
