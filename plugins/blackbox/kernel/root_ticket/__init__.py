"""One click's permission for setup's one root step (DEC-355): the single-use TICKET the dashboard's Set up writes,
and the helper the release manifest names for this machine. Shared by the page that writes it (``desktop``) and the
step that uses it up (``setup.elevate``), which may not import each other.

* :func:`release` — this machine's helper in ``helper/release-manifest.txt``: version, sha256, asset name.
* :func:`issue` — the ticket for one action, bound to that helper, for :data:`TICKET_SECONDS` (0600, in Blackbox's
  home; a newer one replaces it), and the click's SECRET: only its hash is written, the secret goes to setup's process
  by an inherited pipe (:func:`hand_over`, read once by :func:`read_secret`). WHY (the security review): every other
  field of a ticket is public, so without it an agent could write a ticket the root step would take.
* :func:`clean_environment` — the allow-listed environment setup started from the click runs with, naming this
  install's own root-step program (:func:`runner_file`).
* :func:`take` — uses the ticket up FIRST (renamed away, so a retry finds none), then says why it does not allow the
  action for the helper with that secret ("" when it does): a ticket not the person's own regular 0600 file, another
  step or helper, a wrong secret, or one past its time. The caller judges who asks before it (an agent behind the
  run must not spend the person's click).

Usage::

    ticket, secret = root_ticket.issue("install")      # the Set up click
    fd = root_ticket.hand_over(secret)                 # pass_fds=(fd,), env[SECRET_FD_VARIABLE] = str(fd)
    why = root_ticket.take("install", root_ticket.release(), root_ticket.read_secret(os.environ))   # "" means go
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import re
import secrets
import stat
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Mapping

from .. import constants
from ..bounded_files import atomic_write, read_small_text
from ..secret_compare import same_secret

#: What the installer asks root to do.
ACTIONS = ("install", "uninstall")
#: How long a ticket the dashboard wrote stays good: one click's setup reaches its root step well within it.
TICKET_SECONDS = 120
#: The helper's file name in the download folder (and the name root runs it under).
HELPER_NAME = "blackbox-netd"
#: The most a ticket file holds (its five short fields).
TICKET_BYTES = 4096
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MACHINES = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "x86_64", "amd64": "x86_64"}


@dataclass(frozen=True)
class Release:
    """The helper the release manifest names for this machine: its *version*, *sha256* and *asset* file name."""

    version: str
    sha256: str
    asset: str


@dataclass(frozen=True)
class Ticket:
    """One click's permission for one root step: the *action*, the helper it is for, when it ends, and the *proof*
    of the click's secret."""

    action: str
    version: str
    sha256: str
    expires: float
    proof: str   # the sha256 of the click's secret, which travels only by an inherited pipe (never in this file)


def _plugin() -> Path:
    return Path(__file__).resolve().parents[2]


def ticket_file() -> Path:
    return constants.blackbox_home() / "setup" / "root-ticket.json"


def release() -> Release:
    """This machine's helper in ``helper/release-manifest.txt`` (ValueError when the manifest has none)."""
    system = {"Darwin": "darwin", "Linux": "linux"}.get(platform.system(), "")
    asset = f"{HELPER_NAME}-{system}-{_MACHINES.get(platform.machine().lower(), '')}"
    text = (_plugin() / "helper" / "release-manifest.txt").read_text(encoding="utf-8-sig")
    lines = [line.strip() for line in text.splitlines()]
    version = next((line.split(" ", 1)[1] for line in lines if line.startswith("version ")), "")
    sha = next((line.split()[0] for line in lines if line.endswith(f"  {asset}") and len(line.split()) == 2
                and _SHA256.fullmatch(line.split()[0])), "")
    if not (version and sha):
        raise ValueError(f"the release manifest names no helper for {asset}")
    return Release(version, sha, asset)


def _proof(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def issue(action: str) -> tuple[Ticket, str]:
    """Write the ticket for one *action* (the dashboard's Set up, after its asker check; replaces an older one) and
    return it with the click's SECRET, which the caller hands to setup's process by a pipe (:func:`hand_over`). Only the
    secret's hash is written: every other field of a ticket is public, so a ticket an agent writes from them lacks it."""
    if action not in ACTIONS:
        raise ValueError(f"not an action: {action!r}")
    helper = release()
    secret = secrets.token_hex(32)
    ticket = Ticket(action, helper.version, helper.sha256, time.time() + TICKET_SECONDS, _proof(secret))
    atomic_write(ticket_file(), json.dumps(asdict(ticket)), mode=0o600)
    return ticket, secret


def hand_over(secret: str) -> int:   # POSIX only: setup's root step runs on macOS and Linux
    """A pipe's read end holding *secret* (the write end already closed): pass it to setup's process (``pass_fds``) and
    name it in :data:`SECRET_FD_VARIABLE`; close it here once the process started. No file ever holds the secret."""
    import fcntl   # WHY here: POSIX only (a Windows import of this module must not fail)
    read, write = os.pipe()
    try:
        os.write(write, secret.encode("utf-8"))
    finally:
        os.close(write)
    # WHY moved up: the installer opens and closes a few low descriptors itself (``exec 9<>/dev/tty``), which would
    # replace or close a pipe that happened to land on one of them.
    high = fcntl.fcntl(read, fcntl.F_DUPFD, SECRET_FD_FLOOR)
    os.close(read)
    return high


def read_secret(environ: Mapping[str, str]) -> str:
    """The click's secret from the pipe :data:`SECRET_FD_VARIABLE` names in *environ*, read once and closed ("" when
    none was handed over or it can not be read: the ticket is then refused)."""
    named = environ.get(SECRET_FD_VARIABLE, "")
    if not named.isdigit():
        return ""
    fd = int(named)
    try:
        return os.read(fd, SECRET_BYTES).decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _file_refusal(path: Path) -> str:
    """Why the ticket at *path* is not the click's own: a regular file of this person's, 0600 (others could read it)."""
    try:
        facts = os.lstat(path)
    except OSError:
        return "the ticket could not be read"
    if not stat.S_ISREG(facts.st_mode) or facts.st_uid != os.getuid() or stat.S_IMODE(facts.st_mode) != 0o600:   # windows-footgun: ok -- macOS and Linux only
        return "the ticket is not this person's own, or others may read it"
    return ""


def take(action: str, helper: Release, secret: str) -> str:
    """Use the ticket up and say why it does not allow *action* for *helper* with the click's *secret* ("" when it
    does). The caller judges who asks BEFORE this (an agent behind the run must not spend the person's click)."""
    taken = ticket_file().with_name(f"root-ticket.taken-{os.getpid()}.json")
    try:
        os.replace(ticket_file(), taken)   # WHY first: a second run, or a retry, finds no ticket
    except OSError:
        return "no ticket from the dashboard's Set up (a click on its page writes one)"
    try:
        refusal = _file_refusal(taken)
        data = None if refusal else json.loads(read_small_text(taken, TICKET_BYTES) or "")
    except ValueError:
        data = None
    finally:
        taken.unlink(missing_ok=True)
    if refusal:
        return refusal
    if not isinstance(data, dict):
        return "the ticket could not be read"
    wanted = {"action": action, "version": helper.version, "sha256": helper.sha256}
    if any(data.get(key) != value for key, value in wanted.items()):
        return "the ticket is for another step or another helper"
    proof = data.get("proof")
    if not secret or not isinstance(proof, str) or not same_secret(proof, _proof(secret)):
        return "the ticket is not the one the dashboard's Set up wrote (click Set up again)"
    expires = data.get("expires")
    if not isinstance(expires, (int, float)) or time.time() > expires:
        return "the ticket ran out (click Set up again)"
    return ""


#: The variables setup started from the dashboard keeps (DEC-355): what an install needs, the session's display for
#: the password dialog, and nothing that loads code (LD_PRELOAD, DYLD_*, PYTHONPATH, BASH_ENV) or names another
#: helper. Every other variable is dropped.
SETUP_VARIABLES = ("HOME", "USER", "LOGNAME", "SHELL", "PATH", "TMPDIR", "TZ", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE",
                   "HERMES_HOME", "BLACKBOX_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
                   "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY",
                   "DBUS_SESSION_BUS_ADDRESS", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "http_proxy",
                   "https_proxy", "no_proxy", "all_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
                   "NODE_EXTRA_CA_CERTS")
#: The variable that tells the installer to ask through the dialog: the path of this install's own elevate.
RUNNER_VARIABLE = "BLACKBOX_ROOT_RUNNER"
#: The variable naming the inherited pipe that holds the click's secret (:func:`hand_over`, :func:`read_secret`).
SECRET_FD_VARIABLE = "BLACKBOX_ROOT_TICKET_FD"
#: The most a secret is read as (it is 64 hex characters).
SECRET_BYTES = 256
#: The lowest descriptor the pipe is handed on as: above every one the installer opens itself.
SECRET_FD_FLOOR = 100


def runner_file() -> Path:
    """This install's own root-step program (``setup/elevate/__main__.py``): the one value :data:`RUNNER_VARIABLE` may
    hold (the installer refuses any other)."""
    return _plugin() / "setup" / "elevate" / "__main__.py"


def clean_environment(environ: Mapping[str, str]) -> dict[str, str]:
    """The environment setup started from the dashboard runs with: :data:`SETUP_VARIABLES` from *environ*, and
    :data:`RUNNER_VARIABLE` naming :func:`runner_file`."""
    kept = {name: environ[name] for name in SETUP_VARIABLES if environ.get(name)}
    return {**kept, "PATH": kept.get("PATH") or "/usr/bin:/bin:/usr/sbin:/sbin", RUNNER_VARIABLE: str(runner_file())}


__all__ = ["ACTIONS", "HELPER_NAME", "RUNNER_VARIABLE", "SECRET_BYTES", "SECRET_FD_FLOOR", "SECRET_FD_VARIABLE", "SETUP_VARIABLES", "TICKET_BYTES", "TICKET_SECONDS", "Release", "Ticket",
           "clean_environment", "hand_over", "issue", "read_secret", "release", "runner_file", "take", "ticket_file"]
