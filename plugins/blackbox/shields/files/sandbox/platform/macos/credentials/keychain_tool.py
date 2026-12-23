"""Running ``/usr/bin/security`` FOR a sandboxed agent, outside the sandbox (sandbox permissions ``keychain`` and
``keychain-items``; DEC-257). The go-between ``brokered.keychain_items`` decides WHAT may run (one named item, a
closed list of subcommands, never a dump or an export); this only runs it.

Inside the sandbox the agent's ``security`` is Blackbox's stand-in (``shims.security_shim``), which hands the
words to the go-between. Run here, as the person, the tool reaches the keychain with the person's rights.

Bounded, whatever the caller checked: at most :data:`MAX_ARGS` words of :data:`MAX_ARG_CHARS`, none empty or
holding NUL, the first never an option (``security -i`` is an interactive shell over stdin); stdin closed, so a
missing ``-w`` value is never prompted for; a clean environment (nothing of the agent's reaches it); stopped after
:data:`TIMEOUT_SECONDS`, long enough for macOS's own keychain-access dialog, which may ask the person once; out
and err cut to :data:`MAX_OUTPUT_CHARS` each. A malformed request runs nothing and says why (LES-160).

Usage::

    run_security(["find-generic-password", "-w", "-s", "my-tool"])   # (exit code, out, err)
"""

from __future__ import annotations

import os
import subprocess

SECURITY = "/usr/bin/security"
#: Long enough for the person to answer macOS's keychain-access dialog, if the item asks them.
TIMEOUT_SECONDS = 120
MAX_ARGS = 32
MAX_ARG_CHARS = 4096
MAX_OUTPUT_CHARS = 64 * 1024
#: The exit code of a run stopped at :data:`TIMEOUT_SECONDS` (as ``timeout(1)`` says it).
STOPPED = 124
#: The exit code of a request refused before anything ran.
REFUSED = 2


def run_security(argv: list[str]) -> tuple[int, str, str]:
    """Runs ``security`` with exactly *argv* (see the module doc); ``(exit code, out, err)``."""
    refusal = _refusal(argv)
    if refusal:
        return REFUSED, "", f"blackbox: {refusal}"
    env = {"HOME": os.path.expanduser("~"), "USER": os.environ.get("USER", ""), "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}
    try:
        done = subprocess.run([SECURITY, *argv], stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", env=env, timeout=TIMEOUT_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        return STOPPED, "", f"blackbox: security ran longer than {TIMEOUT_SECONDS} s and was stopped"
    return done.returncode, done.stdout[:MAX_OUTPUT_CHARS], done.stderr[:MAX_OUTPUT_CHARS]


def _refusal(argv: object) -> str:
    """Why *argv* is not run, or "" when it may be."""
    if not isinstance(argv, list) or not argv or len(argv) > MAX_ARGS:
        return f"security takes one subcommand and at most {MAX_ARGS - 1} options and values"
    if not all(isinstance(word, str) and word and len(word) <= MAX_ARG_CHARS and "\x00" not in word for word in argv):
        return f"each of security's words must be text, not empty, at most {MAX_ARG_CHARS} characters"
    if argv[0].startswith("-"):
        return "security's own options (an interactive shell, a prompt) are not run for an agent"
    return ""


__all__ = ["MAX_ARGS", "MAX_ARG_CHARS", "MAX_OUTPUT_CHARS", "REFUSED", "SECURITY", "STOPPED", "TIMEOUT_SECONDS", "run_security"]
