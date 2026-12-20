"""The user's protected paths: a file an agent must not touch unless the operator says so.

The operator lists paths in ``protected_paths`` (defaults: :data:`kernel.config.DEFAULT_PROTECTED_PATHS`
— SSH keys, ``.env`` files, key files, cloud credentials, Blackbox's own state). These are personal,
locally-configured rules (``source="custom"``): they always flag, block in block mode (the user
wrote the rule), and are NEVER reported to the community graph — the pattern is the user's own.

Three channels, one rule (KI-363, KI-470): a file tool names its path; a terminal command
names it among words (``cat .env``, ``tar czf x.tgz ~/.ssh``), read through
:mod:`.shell_files`; a code tool (``execute_code``) names it in its code. A wildcard is
checked against the files it would expand to (KI-471) and a link against where it points
(KI-472) — the only places this rule looks at the disk. A terminal command counts when it READS a protected file or
hands a folder holding one whole to a copy or archive — never for where a copy writes (``cp .env.example .env``).

A template (``.env.example``, ``.env.sample``…) is not a secret: it matches only a pattern naming it.

The ONE answer to "does this action touch any of these protected paths, and which" is
:func:`touches` — the person's list (:func:`detect_custom_fileaccess`), Blackbox's own keys
(``guard_secrets``) and any later list ask it. Every path is judged as written AND as what it
resolves to (``..``, links anywhere along it, ``$HOME``, either Unicode spelling of an accented letter,
and — where folders ignore case, macOS and Windows — any mix of capitals): never the caller's spelling (LES-105).

Pattern: **Facade** over :mod:`.reading` (what a call reaches), :mod:`.matching` (a path against a
pattern) and :mod:`.rule` (the answers and the finding).

Usage::

    touches("terminal", {"command": "xxd ~/.ssh/id_rsa"}, ["~/.ssh/*"])
    # -> [PathTouch(tool="terminal", path="~/.ssh/id_rsa", mode="read", pattern="~/.ssh/*")]
    detect_custom_fileaccess("read_file", {"path": "~/.ssh/id_rsa"}, ["~/.ssh/*"])
    detect_custom_fileaccess("terminal", {"command": "cat .env"}, [".env"])
    # -> [Finding(category="fileaccess", source="custom", severity="critical", ...)]
"""

from __future__ import annotations

from .reading import CODE_TOOLS
from .rule import BROWSER_TITLE, PathTouch, detect_custom_fileaccess, mentions, touches

__all__ = ["BROWSER_TITLE", "CODE_TOOLS", "PathTouch", "detect_custom_fileaccess", "mentions", "touches"]
