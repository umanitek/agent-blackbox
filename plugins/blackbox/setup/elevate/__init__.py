"""The installer's one root step, asked through the system's own password dialog when nobody is at a terminal
(DEC-355, superseding DEC-354): the dashboard's Set up runs setup in the background, where sudo can not ask.

The installer runs ``python -m plugins.blackbox.setup.elevate install|uninstall`` in place of ``sudo -n`` (its
``BLACKBOX_ROOT_RUNNER``). Every word of what root runs is decided here, never by the caller. WHY each rule (the
security review of DEC-354): an AI agent running as the person must not raise a real administrator dialog, change
what root runs while the dialog waits, or replay a click.

* **A ticket, once, with the click's secret** (``kernel.root_ticket``, :func:`run`): the dashboard's Set up writes a single-use ticket in Blackbox's
  home after its asker check (no agent-started browser), bound to the action and to the helper's version and
  checksum from the release manifest, for ``root_ticket.TICKET_SECONDS``. A run takes it first by renaming it away, so it is
  used up whatever happens next: a cancelled dialog is never asked again on the same click.
* **Nothing from the caller**: the root script is :data:`ROOT_SCRIPT`, a constant equal to the installer's own
  ``helper_as_root_script``; its values follow it as words. The helper is the file in this module's own download folder, checked against
  the manifest before anyone is asked; root re-checks its own copy. The checksum and version come from the manifest,
  the key folder from ``kernel.system_helper`` and the owner is this process's uid. The variables that name another
  helper (:data:`REFUSED_VARIABLES`) refuse the run.
* **No agent behind it**: an AI agent among this process's parents, an agent's sandbox scope, or parents that can not
  be read refuse the run (``agent_hooks.process_asker``, the rule the browser pairing applies).
* **One dialog at a time**: a lock in Blackbox's home; a second run while one is open is refused, never queued.
* **Audited**: each request leaves one row, ``refused`` (with the reason) or ``asked``, then ``answered`` (the exit).
* **An unanswered window is not "nothing ran"** (exit 124): the helper's receipt decides what is said.

The dialog is the kernel's (``kernel.admin_prompt.run_fixed``). The password never reaches Blackbox.

Usage::

    ticket, secret = root_ticket.issue("install")       # the dashboard's Set up, after its asker check
    code, said = elevate.run("install", parents=lambda: agent_hooks.process_asker(os.getpid()), env=os.environ)
    python -m plugins.blackbox.setup.elevate install    # what the installer runs (exit code: the root step's)
"""

from __future__ import annotations

import contextlib
import hashlib
import os
from pathlib import Path
from typing import Callable, Iterator, Mapping, Optional

from ...kernel import admin_prompt, constants, root_ticket, system_helper
from ...kernel.root_ticket import ACTIONS, HELPER_NAME, Release

#: Variables that name another helper, checksum or a downgrade: honoured at a terminal, never on the dialog path.
REFUSED_VARIABLES = ("BLACKBOX_HELPER_PATH", "BLACKBOX_HELPER_SHA256", "BLACKBOX_HELPER_ALLOW_DOWNGRADE")
#: The exit code of a run refused before any dialog (as a shell says "can not execute").
REFUSED = 126
#: The exit code of a window nobody answered, closed after its wait (the kernel's runners' own).
TIMED_OUT = 124
#: What root runs: the installer's ``helper_as_root_script`` word for word (a drift test keeps them equal). A module
#: constant, never read from a file or built from a value at run time (review CR1); its values come after it as words.
ROOT_SCRIPT = (
    'set -eu\n'
    'unset PKEXEC_UID\n'
    'PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH\n'
    'umask 077\n'
    'src="$1"; want="$2"; verb="$3"; shift 3\n'
    'if [ ! -f "$src" ] || [ -L "$src" ]; then echo "The helper is not a regular file: nothing was run as root." >&2; exit 97; fi\n'
    'dir="$(mktemp -d /var/tmp/blackbox-helper-root.XXXXXX)"\n'
    'trap \'rm -rf "$dir"\' EXIT\n'
    'cp "$src" "$dir/blackbox-netd"\n'
    'if command -v sha256sum >/dev/null 2>&1; then got="$(sha256sum "$dir/blackbox-netd")"; else got="$(shasum -a 256 "$dir/blackbox-netd")"; fi\n'
    'if [ "${got%% *}" != "$want" ]; then echo "The helper changed after it was checked: nothing was run as root." >&2; exit 97; fi\n'
    'chmod 700 "$dir/blackbox-netd"\n'
    'if [ "$verb" = install ]; then\n'
    '    "$dir/blackbox-netd" install --from "$dir/blackbox-netd" --sha256 "$want" "$@"\n'
    'else\n'
    '    "$dir/blackbox-netd" "$verb" "$@"\n'
    'fi\n'
)


def _folder() -> Path:
    return constants.blackbox_home() / "setup"


def download_folder() -> Path:
    """Where the installer puts the checked helper download for this module (the person's, 0700)."""
    return _folder() / "helper-download"


def _account_key_folder() -> Optional[Path]:
    """The folder root writes the plan key to: below the account's home as the password database names it, and only
    when ``$HOME`` names the same one (None otherwise, or on an OS with no such reader yet). WHY (the security review,
    finding 3): ``$HOME`` is the caller's to set, and root would hand the key that signs the helper's plans to it."""
    reader = system_helper.account_key_folder
    found = reader() if reader is not None else None
    if not isinstance(found, Path) or os.path.realpath(found) != os.path.realpath(system_helper.user_key_folder()):
        return None
    return found


def _key_folder_refusal(action: str) -> str:
    if action != "install" or _account_key_folder() is not None:
        return ""
    return "the key folder is not this account's own (its home in the system's account list, and $HOME, must agree)"


def _words(action: str, helper: Release) -> list[str]:
    """The words after ``ROOT_SCRIPT`` for *action*: ``$0`` .. ``$n`` of the root script (its download, the manifest's
    sha, the action; for install the account's own key folder and this person's uid)."""
    words = [HELPER_NAME, str(download_folder() / HELPER_NAME), helper.sha256, action]
    if action == "install":
        words += ["--key-for", str(_account_key_folder()), "--owner", str(os.getuid())]   # windows-footgun: ok -- macOS and Linux only
    return words


def _receipt_sha() -> str:
    """The sha256 the installed helper's public receipt names ("" when there is none or it can not be read)."""
    try:
        text = system_helper.RECEIPT.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return ""
    return next((line.split()[1] for line in text.splitlines() if line.startswith("sha256 ") and len(line.split()) == 2), "")


def _after_unanswered(action: str, helper: Release, output: str) -> tuple[int, str]:
    """A window nobody answered (exit 124) was closed, yet a yes just before may have started the root step (CR2):
    the helper's real state decides what is said, never "nothing ran"."""
    done = _receipt_sha() == helper.sha256 if action == "install" else not system_helper.installed()
    if done:
        return 0, f"The system protection helper is {'installed' if action == 'install' else 'removed'}."
    return TIMED_OUT, (f"{output}\nBlackbox could not tell whether the system protection step ran: the helper is not "
                       "in place yet. Look again in a minute, or open a terminal and run: hermes blackbox setup").strip()


def _download_refusal(helper: Release) -> str:
    path = download_folder() / HELPER_NAME
    try:
        if path.is_symlink() or not path.is_file():
            return "the helper download is missing"
        got = hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return "the helper download could not be read"
    return "" if got == helper.sha256 else "the helper download is not the release's (its checksum differs)"


def _parents_refusal(parents: Callable[[], object]) -> str:
    """Why who asks may not run the root step, by the one rule (``agent_hooks.Asker``: ``placed``, ``acting_agent``)."""
    asker = parents()
    if not getattr(asker, "pid", 0):
        return "Blackbox could not tell which program started this step"
    if getattr(asker, "acting_agent", ""):
        return "an AI agent started this step"
    return "" if getattr(asker, "placed", False) else "Blackbox could not read which programs started this step"


@contextlib.contextmanager
def _one_dialog() -> Iterator[bool]:
    """Holds the one-dialog lock while the block runs; yields False when another run holds it."""
    import fcntl   # WHY here: POSIX only, and this step runs only on macOS and Linux (a Windows import must not fail)
    path = _folder() / "root-dialog.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            yield False
            return
        try:
            yield True
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def _audit(event: str, **detail: object) -> None:
    from ... import audit   # WHY here: only a real run writes the log
    audit.record(event=f"setup_root_{event}", detail=dict(detail))


def _prompt(action: str, helper: Release) -> str:
    verb = "install" if action == "install" else "remove"
    return (f"Blackbox wants to {verb} its system protection helper v{helper.version} "
            f"(checksum {helper.sha256[:12]}…). Type your password to allow it.")


def run(action: str, *, parents: Callable[[], object], env: Mapping[str, str], secret: str = "",
        say: Callable[[str], None] = lambda text: None) -> tuple[int, str]:
    """Run the root step for *action* through the system's dialog (``kernel.admin_prompt.run_fixed``, called here and
    nowhere else: the choke point) — see the module doc: ``(exit code, what to say)``. *say* gets the line the person
    reads just before the window opens (the setup log the page shows). *secret*: the click's, from the inherited pipe
    (``root_ticket.read_secret``). Who asks is judged first, so an agent behind the run can not spend the click."""
    with _one_dialog() as mine:
        if not mine:
            _audit("refused", action=action, reason="already open")
            return REFUSED, "A password window for Blackbox's system protection is already open."
        try:
            helper = root_ticket.release()
        except ValueError as unknown:   # the manifest names no helper for this machine: refused, with its row, like the rest
            _audit("refused", action=action, reason=str(unknown))
            return REFUSED, f"Nothing was run as administrator: {unknown}."
        why = ("" if action in ACTIONS else f"not an action: {action}") or _parents_refusal(parents) \
            or _key_folder_refusal(action) or root_ticket.take(action, helper, secret) \
            or next((f"{name} names another helper; it is honoured only at a terminal" for name in REFUSED_VARIABLES
                     if env.get(name)), "") \
            or _download_refusal(helper) \
            or ("" if admin_prompt.FIXED_DIALOG else "this system has no password dialog Blackbox can use")
        if why:
            _audit("refused", action=action, reason=why)
            return REFUSED, f"Nothing was run as administrator: {why}."
        _audit("asked", action=action, version=helper.version, sha256=helper.sha256)
        say(f"A password window opens now for the system protection helper v{helper.version} "
            f"(checksum {helper.sha256[:12]}).")
        code, output = admin_prompt.run_fixed(["/bin/sh", "-c", ROOT_SCRIPT, *_words(action, helper)],
                                              _prompt(action, helper))
        if code == TIMED_OUT:
            code, output = _after_unanswered(action, helper, output)
        _audit("answered", action=action, exit=code)
        return code, output


__all__ = ["REFUSED", "REFUSED_VARIABLES", "ROOT_SCRIPT", "TIMED_OUT", "download_folder", "run"]
