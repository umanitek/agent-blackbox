"""Linux's system protection helper (``helper/src/platform/linux/install.rs`` writes these): its
root-only folder, its program, its systemd unit, its public receipt, and the person's key folder
(``~/.config/blackbox/helper``, fixed: :func:`user_key_folder`)."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Optional

#: How long the read-only `systemctl is-active` query may take (it starts nothing).
_IS_ACTIVE_SECONDS = 5.0
#: `systemctl is-active` exit codes that mean the unit is stopped (inactive / failed / not loaded). WHY only these
#: (measured on real systems in code review): it also exits 1 when it can not reach the system bus — which the agent
#: sandbox closes — so a non-zero code is NOT "stopped"; reading it so would call a working helper stopped.
_STOPPED_CODES = (3, 4)


def _active_from_code(code: int) -> Optional[bool]:
    """Read `systemctl is-active`'s exit code: True active (0), False stopped (:data:`_STOPPED_CODES`), None when it
    can not be told (1 = the system bus could not be reached, or any other code)."""
    if code == 0:
        return True
    if code in _STOPPED_CODES:
        return False
    return None


def running() -> Optional[bool]:
    """Whether the helper's systemd unit is active right now, read-only (``systemctl is-active``, which starts
    nothing): True active, False stopped, None when it can not be told (no ``systemctl``, the query failed, or the
    system bus was unreachable). For ``blackbox status`` to say "installed, but not running" (BB-225)."""
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return None
    try:
        done = subprocess.run([systemctl, "is-active", "--quiet", LABEL], timeout=_IS_ACTIVE_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return _active_from_code(done.returncode)

HOME = Path("/var/lib/blackbox/netd")
BINARY = Path("/usr/local/libexec/blackbox/blackbox-netd")
#: The systemd unit's name (what ``systemctl`` takes).
LABEL = "blackbox-netd.service"
#: The service definition the helper's own install writes (a systemd unit).
SERVICE = Path("/etc/systemd/system") / LABEL
SERVICE_KIND = "systemd service"
#: How a person installs it here (KI-661: the macOS advice named a companion app Linux does not have).
INSTALL_HOW = ("Install it by running Blackbox's installer again with --system-protection "
               "(sudo asks for your password once).")
#: ``sha256 <hex>`` of the installed program, 0644, readable without root.
RECEIPT = Path("/var/lib/blackbox/netd-installed")


#: The key's file name (``system_helper.KEY_FILE_NAME``; spelled here too: the package entry imports
#: this module first).
_KEY_FILE = "plan.key"


#: The fixed key folder, below a home (BB-LINUX-094).
_KEY_FOLDER = Path(".config") / "blackbox" / "helper"


def account_key_folder() -> Optional[Path]:
    """The FIXED key folder below this account's home as the password database names it (``~/.config/blackbox/helper``),
    never ``$HOME`` and never ``$XDG_CONFIG_HOME``; None when the account is unknown or its home is not an absolute
    folder below ``/``. Root writes the plan key here at Set up (``--key-for``). WHY neither variable: both are the
    caller's to set, and an agent that set one (``XDG_CONFIG_HOME`` at a folder of its own with a planted key, which
    :func:`user_key_folder`'s old-place rule would follow) would have root hand it the key that signs the helper's
    plans (the 1.10 security sweep, finding 3). Once root wrote it here, :func:`user_key_folder` reads this one too."""
    import pwd   # WHY here: a module that imports this one is also read on Windows (no pwd there)
    try:
        home = pwd.getpwuid(os.getuid()).pw_dir   # windows-footgun: ok -- Linux only
    except KeyError:
        return None
    if not home or not os.path.isabs(home) or os.path.normpath(home) == "/":
        return None
    return Path(os.path.normpath(home)) / _KEY_FOLDER


def user_key_folder() -> Path:
    """The person's folder holding the key that signs the helper's plans and checks its reports:
    ``~/.config/blackbox/helper``, ONE fixed place the installer and the dashboard agree on, whatever
    ``XDG_CONFIG_HOME`` says (BB-LINUX-094). WHY fixed: the installer wrote the key under the value of
    the moment, and a dashboard started after the person moved ``XDG_CONFIG_HOME`` looked in the new
    folder, found no key and served the helper unsigned plans, which it rightly ignored: every agent
    started with no network. A machine installed while ``XDG_CONFIG_HOME`` was set keeps its key in
    that folder: it is read there while the fixed folder holds none (the installer moves it at its next
    run)."""
    fixed = Path.home() / ".config" / "blackbox" / "helper"
    if (fixed / _KEY_FILE).exists():
        return fixed
    config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    legacy = Path(config) / "blackbox" / "helper" if config.startswith("/") else fixed
    return legacy if (legacy / _KEY_FILE).exists() else fixed


#: The fixed key folder's parts below the home, walked by :func:`key_folder_problem`.
_KEY_PARTS = (".config", "blackbox", "helper")


def key_folder_problem() -> str:
    """Why the person's key folder must not be read, in their words, or "" when it may (BB-LINUX-099).

    Walks ``~/.config/blackbox/helper`` part by part with ``home_folder::open_below``'s rule: a link
    is followed when its target belongs to the home's owner, wherever it is (a dotfiles set-up, or
    ``~/.config`` on another disk: the review, decided); a link into a folder root or another user
    owns, or a part that can not be read, is the problem. WHY: with ``~/.config`` linked to
    ``/root/.config`` the key gave "Permission denied", the dashboard served unsigned plans and the
    root helper obeyed none, so every agent lost its network and nobody was told. The dashboard
    names this, and every other reason the key can not be read (``helper_link.key_problem``).
    """
    home = Path.home()
    try:
        owner = home.stat().st_uid
    except OSError:
        return ""
    fixed = _walk(home, Path(*_KEY_PARTS), owner)
    # The folder judged is the one user_key_folder reads (cycle 12's re-verifier): the fixed one
    # whenever a key is there, whatever the XDG folder holds.
    if (home.joinpath(*_KEY_PARTS) / _KEY_FILE).exists():
        return fixed
    # No key in the fixed folder: the XDG_CONFIG_HOME folder the key may still be read from (G10.3).
    config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    if config.startswith("/"):
        # Resolved first, as the reader opens it (verifier, cycle 12; reviewer): /home/me/../other, or a link, passed by spelling.
        legacy = Path(os.path.realpath(config)) / "blackbox" / "helper"
        try:
            moved = _walk(home, legacy.relative_to(home), owner)
        except ValueError:   # outside the home: the system's own links on the way are not the person's
            moved = _owner_problem(legacy, owner)
        if moved or (legacy / _KEY_FILE).exists():
            return moved
    return fixed


def _walk(base: Path, relative: Path, owner: int) -> str:
    """The first problem on the way from *base* down *relative*: a part that can not be read, or a link
    into a folder *owner* does not own (``home_folder::open_below``'s rule); "" when there is none."""
    path = base
    for part in relative.parts:
        path = path / part
        shown = "~/" + str(path.relative_to(Path.home())) if str(path).startswith(str(Path.home()) + "/") else str(path)
        try:
            info = path.lstat()
        except FileNotFoundError:
            return ""
        except OSError as error:
            return f"{shown} can not be read ({error.strerror})"
        if stat.S_ISLNK(info.st_mode):
            target = Path(os.path.realpath(path))
            try:
                held = target.stat().st_uid
            except OSError as error:
                return f"{shown} is a link to {target}, which can not be read ({error.strerror})"
            if held != owner:
                return (f"{shown} is a link to {target}, which belongs to {_account(held)}, not you: Blackbox reads "
                        "its key only from your own folders")
    return ""


def _owner_problem(folder: Path, owner: int) -> str:
    """For a key folder outside the home: the folder itself (links resolved) must be *owner*'s; "" when
    it is, or when it is not there."""
    try:
        held = Path(os.path.realpath(folder)).stat().st_uid
    except FileNotFoundError:
        return ""
    except OSError as error:
        return f"{folder} can not be read ({error.strerror})"
    return "" if held == owner else f"{folder} belongs to {_account(held)}, not you: Blackbox reads its key only from your own folders"


def _account(uid: int) -> str:
    """*uid*'s account name, or ``uid N`` when it has none."""
    import pwd   # late: POSIX only, and only a refused link asks
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"uid {uid}"


def user_key_folders() -> tuple[Path, ...]:
    """Every folder a plan key may be read from (:func:`user_key_folder` picks among them): the fixed
    one, and the one ``XDG_CONFIG_HOME`` names in THIS process's environment. WHY both (review residual
    on 055fcebb0a): the hooks work this out in the hook's environment, whose ``XDG_CONFIG_HOME`` can
    differ from the dashboard's; every one is a protected place, so no agent plants or removes a key."""
    fixed = Path.home() / ".config" / "blackbox" / "helper"
    config = os.environ.get("XDG_CONFIG_HOME", "").strip()
    moved = Path(config) / "blackbox" / "helper" if config.startswith("/") else fixed
    return tuple(dict.fromkeys((fixed, moved)))
