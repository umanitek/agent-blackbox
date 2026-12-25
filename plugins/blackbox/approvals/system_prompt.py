"""Confirming a held change WITHOUT a paired companion app: the operating system asks for the user's
password.

The dashboard is a web page, and whoever holds its token can script that page. A "Confirm"
button inside it would prove nothing. What a program cannot do on its own is answer the
system's authentication prompt, which macOS (SecurityAgent) or polkit draws, asking for the
password. So the page's "Confirm" asks the core to show that prompt, naming the change. The
change is approved only when the person types the password.

* macOS: ``osascript -e 'do shell script "/usr/bin/true" with prompt "…" with administrator privileges'``
* Linux: ``pkexec <confirm program>`` (the desktop's polkit agent asks; the page and ``blackbox approve`` show the
  reasons). The program is ``kernel.admin_prompt.confirm_program``: the no-op the system protection helper places, which
  Blackbox's own polkit action names so the dialog says Blackbox's message, else ``/bin/true`` (polkit's "run
  /bin/true", as before)
* anywhere else: unavailable. The change then waits for a paired companion app.

Nothing privileged runs: the authenticated command is ``true``. One prompt at a time, and each
held request is asked at most once. Limits (UI automation through Accessibility) are those of
a companion app's native dialog.

A prompt the system could not SHOW is not an attempt (BB-025): on a server with no desktop,
``pkexec`` is installed but no polkit agent can draw its dialog. :func:`ask` then answers
:data:`NOT_SHOWN`, the caller gives the request's claim back, and :func:`available` is False
from then on in this process, so the page and ``blackbox approve`` offer the terminal instead.
A dismissed prompt or a wrong password is :data:`REFUSED` and still counts.

Pattern: **Strategy**. :data:`PROMPTERS` holds one per platform, and tests replace it.

Usage::

    if system_prompt.available() and system_prompt.ask(["Switch Blackbox to Audit mode"]) == system_prompt.CONFIRMED:
        store.approve_confirmed(held.id)
"""

from __future__ import annotations

import os
import platform
import re
import subprocess
import threading
from typing import Callable, Sequence

from ..kernel import admin_prompt
from ..kernel.display_safety import show_hidden

#: macOS's dialog program, run by its own path (never one found on PATH).
OSASCRIPT = "/usr/bin/osascript"
#: How long the person has to answer the prompt.
PROMPT_TIMEOUT_SECONDS = 120
#: The most text the reasons of one change may take in the prompt. A change whose reasons take more is
#: refused before it is held (:func:`fits`): nobody is asked to confirm what they can not read whole.
MAX_REASONS_CHARS = 1000
#: What AppleScript reads inside a quoted text, shown as its code (``<U+0022>``) like anything hidden.
_UNSAFE = re.compile(r"[\"\\]")
#: What a change too long to show answers.
TOO_LONG = ("This change is too long to show you whole, so it can not be confirmed in one go. "
            "Nothing was changed: make it in smaller parts.")
_one_at_a_time = threading.Lock()

#: What :func:`ask` answers: the person passed the prompt; dismissed it or failed it; or no prompt
#: was shown (no prompter, one already open, or the system has nothing to draw it with).
CONFIRMED, REFUSED, NOT_SHOWN = "confirmed", "refused", "not-shown"
#: Set once the system said it can draw no prompt here (a server with no desktop): for good, in this process.
NO_PROMPT_SEEN = threading.Event()
#: What each system says when it has nothing to draw its prompt with.
_LINUX_NO_AGENT = b"no authentication agent"
_MAC_NO_INTERACTION = (b"(-1713)", b"no user interaction allowed")

Prompter = Callable[[str], str]


def _shown(reasons: Sequence[str]) -> str:
    """Every reason, whole: anything hidden in it as its code (``display_safety.show_hidden``, as
    ``blackbox approve`` shows it), quotes and backslashes too."""
    whole = "; ".join(show_hidden(reason, limit=len(str(reason))) for reason in reasons)
    return _UNSAFE.sub(lambda match: f"<U+{ord(match.group()):04X}>", whole)


def fits(reasons: Sequence[str]) -> bool:
    """Whether the person can be shown every one of *reasons*, whole (:data:`MAX_REASONS_CHARS`)."""
    return len(_shown(reasons)) <= MAX_REASONS_CHARS


def prompt_text(reasons: Sequence[str]) -> str:
    """What the prompt says: a fixed header and EVERY reason, whole. Raises ValueError when they do not
    fit: the prompt is then not shown, never shown in part."""
    if not fits(reasons):
        raise ValueError(TOO_LONG)
    return "Blackbox: allow turning protection DOWN? " + _shown(reasons) + ". Only if YOU asked for it."


def _mac(text: str) -> str:
    script = f'do shell script "/usr/bin/true" with prompt "{text}" with administrator privileges'
    done = subprocess.run([OSASCRIPT, "-e", script], capture_output=True, timeout=PROMPT_TIMEOUT_SECONDS, check=False)
    return _outcome(done, _MAC_NO_INTERACTION)


def _linux(_text: str) -> str:
    # WHY the system's own pkexec, never PATH's: a program named pkexec earlier on the dashboard's PATH would answer 0,
    # and the change would count as the person's confirmation (kernel.admin_prompt vouches for the one it names).
    pkexec = admin_prompt.system_pkexec()
    if not pkexec:
        return NOT_SHOWN
    program = admin_prompt.confirm_program() or "/bin/true"
    done = subprocess.run([pkexec, program], capture_output=True, timeout=PROMPT_TIMEOUT_SECONDS, check=False)
    return _outcome(done, (_LINUX_NO_AGENT,))


def _outcome(done: subprocess.CompletedProcess, no_prompt: tuple[bytes, ...]) -> str:
    if done.returncode == 0:
        return CONFIRMED
    said = (done.stderr or b"").lower()
    return NOT_SHOWN if any(words in said for words in no_prompt) else REFUSED


PROMPTERS: dict[str, Prompter] = {"Darwin": _mac, "Linux": _linux}


def _prompter() -> Prompter | None:
    system = platform.system()
    if system == "Darwin" and os.access(OSASCRIPT, os.X_OK):   # the one _mac runs, by its path
        return PROMPTERS["Darwin"]
    if system == "Linux" and admin_prompt.system_pkexec():
        return PROMPTERS["Linux"]
    return None


def available() -> bool:
    """True when this machine can show the password prompt (a prompter, and the system has not
    said it has nothing to draw it with)."""
    return _prompter() is not None and not NO_PROMPT_SEEN.is_set()


def ask(reasons: Sequence[str]) -> str:
    """Show the system's prompt naming *reasons*: :data:`CONFIRMED` only when the person passed it;
    :data:`REFUSED` when dismissed, failed or timed out; :data:`NOT_SHOWN` when no prompt appeared
    (none here, one already open, or the system has nothing to draw it — remembered, see
    :data:`NO_PROMPT_SEEN`)."""
    if not fits(reasons):
        return REFUSED   # the gate refuses such a change before it is held; never asked in part
    prompter = _prompter() if available() else None
    if prompter is None or not _one_at_a_time.acquire(blocking=False):
        return NOT_SHOWN
    try:
        outcome = prompter(prompt_text(reasons))
    except (OSError, subprocess.SubprocessError):
        return REFUSED
    finally:
        _one_at_a_time.release()
    if outcome == NOT_SHOWN:
        NO_PROMPT_SEEN.set()
    return outcome
