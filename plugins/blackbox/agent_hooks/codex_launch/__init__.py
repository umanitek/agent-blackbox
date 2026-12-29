"""Whether Blackbox's launcher starts Codex without Codex's own sandbox (BB-216, BB-224).

Codex's own sandbox can not start inside Blackbox's: macOS starts none inside another (``sandbox_apply: Operation not
permitted``), and on Linux its bubblewrap fails there. So Codex could run no command at all. ``--sandbox danger-full-access`` on that one launch makes it work: Blackbox's sandbox still
holds. It covers less than Codex's own (writes outside the project, the network through Blackbox's proxy), so the person
says yes first: the sandbox permission :data:`PERMISSION`.

The launcher proves its own half (its sandbox applies, the internet limit's proxy answers) and asks here for Codex's half,
every start. The answer is *switch* only when everything is known; whatever is not recognised keeps Codex as it is, and
the reason is said. Never overridden: read-only, from a flag, a ``-c`` value, any config layer, a profile, or Codex's own
default in a folder it was never told to trust (what the project's own files say never lifts it: a repository brings any it likes);
a managed policy; a permission profile; the choice a resumed session kept. Nothing is written, and the
approval setting and the bypass flag are never used.

Codex's rules were read in its source at ``rust-v0.180.0`` (``utils/cli/src/shared_options.rs``: a sandbox flag after the
subcommand wins; ``config/src/config_toml.rs`` ``derive_permission_profile``; ``config/src/loader/``: the layers and the
managed sources; ``cloud-config/src/cache.rs``).

Usage::

    decide(["exec", "fix it"], allowed=True, limited=True, cwd=Path.cwd(), codex_home=home)   # Answer(switch=True, …)
    main(["yes", "limited", "exec", "fix it"])   # what the launcher runs: prints "switch 0 danger-full-access",
                                                 # "keep <reason>", or nothing when Codex would start no sandbox
"""

from __future__ import annotations

import json
import os
import socket
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

from ...kernel.bounded_files import read_small_text
from ..observe import hook_trust
from .command_line import NOTHING_TO_DO, Launch, NotKnown, read

#: The sandbox permission that is the person's yes, and its name on the permissions page (the catalogue's own; a drift
#: test holds them together: ``shields`` may not import this package, nor this package it).
PERMISSION, PERMISSION_NAME = "codex-own-sandbox", "Codex without its own sandbox"
FULL_ACCESS, READ_ONLY, WORKSPACE_WRITE = "danger-full-access", "read-only", "workspace-write"
#: Codex's configuration of the whole machine, and the files that hold an administrator's policy for it.
SYSTEM_CONFIG = "/etc/codex/config.toml"
MANAGED_FILES = ("/etc/codex/requirements.toml", "/etc/codex/managed_config.toml", "/Library/Managed Preferences/com.openai.codex.plist")
_MANAGED_PER_USER = "/Library/Managed Preferences/{user}/com.openai.codex.plist"
#: The same in Codex's home: a managed file, and the copies it keeps of a cloud policy. It keeps such a copy for EVERY ChatGPT
#: account, with empty lists when there is no policy, so the file's presence says nothing (:func:`_holds_policy`).
_MANAGED_IN_HOME, _CLOUD_COPIES = "managed_config.toml", ("cloud-config-bundle-cache.json", "cloud-requirements-cache.json", "managed-config-*.json")
_POLICY_LISTS = ("config_toml", "requirements_toml")
_MAX_CONFIG_BYTES = 1024 * 1024
_PROXY_SECONDS = 2.0

#: Said first in every reason: what the person sees go wrong.
_FAILS = "Codex can not run commands here: its own sandbox can not start inside Blackbox's"
_NOT_ALLOWED = (f"{_FAILS}. You can let Blackbox start Codex without its own sandbox; Blackbox's still holds. You lose what Codex's "
                "adds: Codex could then write outside the project, in your other folders too, and its commands reach the internet through "
                f"Blackbox's check. To allow it: Blackbox dashboard, File Shield, sandbox permissions, \"{PERMISSION_NAME}\", Allow for "
                "Codex. Then start Codex again.")


@dataclass(frozen=True)
class Answer:
    """*switch*: start this launch with full access. *place*: the 1-based argument to replace by *text*; 0 puts
    ``--sandbox danger-full-access`` before the arguments. *reason*: why not, "" when there is nothing to say."""

    switch: bool = False
    place: int = 0
    text: str = FULL_ACCESS
    reason: str = ""

    def argv(self, args: list[str]) -> list[str]:
        """*args* as the launcher will hand them to Codex."""
        if not self.switch:
            return list(args)
        if not self.place:
            return ["--sandbox", self.text, *args]
        return [*args[:self.place - 1], self.text, *args[self.place:]]


def _keep(why: str) -> Answer:
    return Answer(reason=f"{_FAILS}. Blackbox left it on because {why}.")


def _layer(path: Path) -> dict[str, Any]:
    """One config file of Codex's; {} when there is none. NotKnown when it is there and can not be read as TOML."""
    if not os.path.lexists(path):
        return {}
    text = read_small_text(str(path), _MAX_CONFIG_BYTES)
    try:
        if text is None:
            raise ValueError("not readable")
        return tomllib.loads(text)
    except ValueError as exc:
        raise NotKnown(f"{path} could not be read") from exc


def _repository(folder: Path) -> Path:
    return next((each for each in (folder, *folder.parents) if os.path.lexists(each / ".git")), folder)


@dataclass(frozen=True)
class _Layer:
    """One config file's *settings*. *persons*: the person's own, or of a project the person told Codex to trust: only
    there may a setting loosen the sandbox; any other project's file can only tighten it."""

    settings: dict[str, Any]
    persons: bool = True


def _layers(launch: Launch, folder: Path, home: Path, trusted: bool) -> Iterator[_Layer]:
    """Every config layer that can hold a sandbox choice for this launch. A project's is read even when Codex would skip it."""
    yield _Layer(_layer(Path(SYSTEM_CONFIG)))
    yield _Layer(_layer(home / "config.toml"))
    if launch.profile:
        chosen = home / f"{launch.profile}.config.toml"
        if not chosen.is_file():
            raise NotKnown(f"the profile {launch.profile} has no file Blackbox knows")
        yield _Layer(_layer(chosen))
    for each in (folder, *folder.parents):   # up to the root: which folder Codex takes as the project's top is configurable
        if each / ".codex" != home:
            yield _Layer(_layer(each / ".codex" / "config.toml"), trusted)


def _refuse_other_ways(table: dict[str, Any]) -> None:
    """NotKnown when *table* decides the sandbox or the hooks another way than ``sandbox_mode``."""
    features = table.get("features")
    if isinstance(features, dict) and (features.get("hooks") is False or features.get("codex_hooks") is False):
        raise NotKnown("hooks are switched off in Codex's settings, so Blackbox could not check what it does")
    if "default_permissions" in table or "permissions" in table:
        raise NotKnown("Codex's settings use a permission profile")


def _profile_tables(layers: list[_Layer]) -> Iterator[_Layer]:
    """The legacy profiles the layers select, wherever they are held: Codex merges the files before it looks one up, so
    one file can name a profile another holds. NotKnown for one no file holds."""
    for selecting in layers:
        if "profile" not in selecting.settings:
            continue
        name, found = str(selecting.settings["profile"]), False
        for holding in layers:
            profiles = holding.settings.get("profiles")
            table = profiles.get(name) if isinstance(profiles, dict) else None
            if isinstance(table, dict):
                found = True
                yield _Layer(table, selecting.persons and holding.persons)
        if not found:
            raise NotKnown("the profile Codex's settings name is in none of them")


def _modes(layers: list[_Layer]) -> list[str]:
    """The sandbox modes *layers* name, a selected legacy profile's too; from a project not trusted, never a looser one."""
    named = []
    for layer in (*layers, *_profile_tables(layers)):
        _refuse_other_ways(layer.settings)
        if "sandbox_mode" not in layer.settings:
            continue
        mode = str(layer.settings["sandbox_mode"])
        if layer.persons or mode not in (WORKSPACE_WRITE, FULL_ACCESS):
            named.append(mode)
    return named


def _trust(user: dict[str, Any], folder: Path) -> set[str]:
    """What the person told Codex about *folder* or its repository: ``trusted``, ``untrusted``, or nothing. With either, its
    default is not read-only; only in a trusted one do the project's own settings count."""
    projects = user.get("projects")
    if not isinstance(projects, dict):
        return set()
    asked = {str(path) for each in (folder, _repository(folder)) for path in (each, each.resolve())}
    told = {str(projects[path].get("trust_level")) for path in asked if isinstance(projects.get(path), dict)}
    return told & {"trusted", "untrusted"}


def _holds_policy(copy: Path) -> bool:
    """False only for a copy that says in Codex's own format that there is no policy. Its age is not judged: Codex asks again
    at each start, and holds an administrator's requirements against the flag itself."""
    try:
        bundle = json.loads(read_small_text(str(copy), _MAX_CONFIG_BYTES) or "")["signed_payload"]["bundle"]
        return any(bundle[name]["enterprise_managed"] != [] for name in _POLICY_LISTS)
    except (ValueError, KeyError, TypeError):
        return True


def _managed(home: Path) -> bool:
    user = os.path.basename(os.path.expanduser("~"))
    files = (*MANAGED_FILES, _MANAGED_PER_USER.format(user=user), home / _MANAGED_IN_HOME)
    return any(os.path.lexists(path) for path in files) or \
        any(_holds_policy(copy) for pattern in _CLOUD_COPIES for copy in home.glob(pattern))


def _sandbox_of(launch: Launch, folder: Path, home: Path) -> Optional[str]:
    """The sandbox mode Codex would start *launch* with; read-only when anything asks for it. NotKnown when not told."""
    trust = _trust(_layer(home / "config.toml"), folder)
    named = [*launch.modes, *_modes(list(_layers(launch, folder, home, trust == {"trusted"})))]
    if READ_ONLY in named:
        return READ_ONLY
    unknown = set(named) - {WORKSPACE_WRITE, FULL_ACCESS}
    if unknown:
        raise NotKnown("its sandbox setting is one Blackbox does not know")
    if named:
        return named[0]   # flags first; the layers below only when no flag names one
    return WORKSPACE_WRITE if trust else None


def decide(args: list[str], *, allowed: bool, limited: bool, cwd: Path, codex_home: Path) -> Answer:
    """What the launcher does with Codex started as ``codex *args*`` in *cwd*. *allowed*: the person's yes is in the signed
    profile; *limited*: Blackbox's sandbox applies and the internet limit's proxy answered, proven by the launcher now."""
    try:
        launch = read(args)
        if launch is NOTHING_TO_DO or launch.modes[:1] == (FULL_ACCESS,):
            return Answer()
        folder = Path(os.path.normpath(cwd / launch.folder))
        if not folder.is_dir():
            raise NotKnown(f"the folder {launch.folder} could not be read")
        if _managed(codex_home):
            return _keep("Codex is managed by a policy on this computer, which Blackbox never overrides")
        mode = _sandbox_of(launch, folder, codex_home)
        if launch.unseen and not launch.place and mode != READ_ONLY:
            return _keep(f"{launch.unseen} can have a sandbox choice of its own that Blackbox can not see. To say it yourself, start it "
                         "with --sandbox workspace-write")
    except (NotKnown, OSError) as exc:
        return _keep(f"it could not tell what this start would do: {exc}" if isinstance(exc, NotKnown) else "Codex's settings could not be read")
    if mode == FULL_ACCESS:
        return Answer()
    if mode == READ_ONLY:
        return _keep("Codex is set to read-only, which Blackbox never overrides")
    if mode is None:
        return _keep("Codex is read-only in a folder you have not told it to trust. Trust the folder in Codex, or start it with "
                     "--sandbox workspace-write")
    if not allowed:
        return Answer(reason=_NOT_ALLOWED)
    if not limited:
        return _keep("Blackbox's own sandbox with its internet limit is not proven on for this start")
    trust = hook_trust.codex_trust(codex_home / "hooks.json")
    if not trust.runs:
        return _keep("Codex does not run Blackbox's hooks yet: " + hook_trust.CODEX_TRUST_STEP)
    return Answer(switch=True, place=launch.place, text=launch.prefix + FULL_ACCESS)


def _limited(told: str) -> bool:
    """The internet limit as the launcher told it: ``limited`` (it asked the proxy itself), ``proxy:PORT`` (it answers now)."""
    kind, _, port = told.partition(":")
    if kind != "proxy" or not port.isdigit():
        return told == "limited"
    try:
        socket.create_connection(("127.0.0.1", int(port)), timeout=_PROXY_SECONDS).close()
    except (OSError, OverflowError):
        return False
    return True


def main(argv: list[str]) -> int:
    """The launcher's question: ``<yes|no> <limited|proxy:PORT|open> <codex's arguments>``; one line on stdout (module doc)."""
    allowed, limited, args = argv[0] == "yes", _limited(argv[1]), argv[2:]
    home = Path(os.environ.get("CODEX_HOME") or os.path.expanduser("~/.codex"))
    answer = decide(args, allowed=allowed, limited=limited, cwd=Path.cwd(), codex_home=home)
    if answer.switch:
        sys.stdout.write(f"switch {answer.place} {answer.text}\n")
    elif answer.reason:
        sys.stdout.write("keep " + "".join(char if char.isprintable() else "?" for char in answer.reason) + "\n")
    return 0


__all__ = ["FULL_ACCESS", "MANAGED_FILES", "PERMISSION", "PERMISSION_NAME", "SYSTEM_CONFIG", "Answer", "decide", "main"]
