"""Codex's command line, as far as its sandbox depends on it (``utils/cli/src/shared_options.rs``, ``cli/src/main.rs``,
``exec/src/cli.rs`` at ``rust-v0.180.0``).

An option not listed here is not guessed at: it might take a value, or choose a sandbox. :class:`NotKnown` says so.

Usage::

    read(["exec", "-s", "workspace-write", "x"])   # Launch(modes=("workspace-write",), place=3, …)
    read(["login"]) is NOTHING_TO_DO               # Codex starts no sandbox of its own there
"""

from __future__ import annotations

import re
from dataclasses import dataclass

#: The commands that run the agent; any other of Codex's commands starts none.
_RUNS_AGENT = frozenset({"exec", "e", "review", "resume", "fork"})
#: A session taken up again keeps the sandbox choice made inside it (Codex stores it), which its command line does not show.
_RESUMES = frozenset({"resume", "fork"})
_OTHER_COMMANDS = frozenset("""agents login logout mcp plugin app-server remote-control app completion update doctor sandbox debug queue archive delete
    migrate-rollouts migrate-nfs-db unarchive exec-server features help execpolicy apply a cloud mcp-server responses-api-proxy""".split())
#: Options that change nothing about the sandbox: with a value, and without.
_WITH_VALUE = frozenset("""--image -i --model -m --local-provider --add-dir --ask-for-approval -a --enable --output-schema --color -o
    --output-last-message --base --commit --title""".split())
_ALONE = frozenset("""--oss --search --no-alt-screen --strict-config --subagents --no-subagents --json --skip-git-repo-check
    --ephemeral --last --all --uncommitted --no-daemon --include-non-interactive""".split())
#: No agent runs here, or it has no sandbox to start already.
_NOTHING = frozenset("--help -h --version -V --yolo --dangerously-bypass-approvals-and-sandbox --cloud --remote".split())
_SANDBOX, _CONFIG, _PROFILE, _FOLDER = ("--sandbox", "-s"), ("--config", "-c"), ("--profile", "-p"), ("--cd", "-C")
#: A ``-c`` key that can decide the sandbox, the hooks or the trust in another way than ``sandbox_mode``.
_DECIDES = re.compile(r"(?:default_permissions|permissions|profiles?|projects|features|hooks|sandbox\w*)(?:\.|$)")
_PROFILE_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")


class NotKnown(Exception):
    """This start holds something whose effect on Codex's sandbox can not be told; the message says what."""


@dataclass(frozen=True)
class Launch:
    """One start of the agent: the sandbox *modes* its flags name (Codex's order: the last flag, then ``-c``), the 1-based
    *place* of the argument that holds the flag's value (0: none) with what stands before the value in it (*prefix*),
    the config *profile* and the *folder* it names. *unseen*: it may start with a sandbox choice nothing here shows (a resumed
    session's own, a new worktree's trust), so only a flag that names the mode can tell."""

    modes: tuple[str, ...] = ()
    place: int = 0
    prefix: str = ""
    profile: str = ""
    folder: str = "."
    unseen: str = ""


NOTHING_TO_DO = Launch(folder="")


def _option(args: list[str], index: int, names: tuple[str, ...]) -> tuple[str, int, str]:
    """``(value, its index, what stands before it there)`` of the option at *index*, in every spelling clap takes."""
    word = args[index]
    long, short = names
    if word in names:
        if index + 1 >= len(args):
            raise NotKnown(f"{word} has no value")
        return args[index + 1], index + 1, ""
    prefix = f"{long}=" if word.startswith(f"{long}=") else f"{short}=" if word.startswith(f"{short}=") else short
    return word[len(prefix):], index, prefix


def _is(word: str, names: tuple[str, ...]) -> bool:
    long, short = names
    return word in names or word.startswith(f"{long}=") or (word.startswith(short) and not word.startswith("--"))


def _config_mode(pair: str) -> tuple[str, ...]:
    """The sandbox mode a ``-c key=value`` names; NotKnown when it decides the sandbox or the hooks another way."""
    key, _, value = pair.partition("=")
    key = re.sub(r"[\s\"']", "", key)
    if key == "sandbox_mode":
        return (value.strip().strip("\"'"),)
    if _DECIDES.match(key) and not key.startswith("sandbox_workspace_write"):
        raise NotKnown(f"-c {key} is set")
    return ()


def read(args: list[str]) -> Launch:
    """What *args* (Codex's, without its name) say about the sandbox, or :data:`NOTHING_TO_DO`."""
    flag, place, prefix, configured, profile, folder = "", 0, "", (), "", "."
    command, unseen, index = "", "", 0
    while index < len(args) and args[index] != "--":
        word = args[index]
        name = word.partition("=")[0]
        if name in _NOTHING:
            return NOTHING_TO_DO
        if _is(word, _SANDBOX):
            if flag:
                raise NotKnown("--sandbox is given twice")
            flag, index, prefix = _option(args, index, _SANDBOX)
            place = index + 1
        elif _is(word, _CONFIG):
            pair, index, _ = _option(args, index, _CONFIG)
            configured += _config_mode(pair)
        elif _is(word, _PROFILE):
            profile, index, _ = _option(args, index, _PROFILE)
            if not _PROFILE_NAME.fullmatch(profile):
                raise NotKnown("the profile's name is not one Blackbox knows")
        elif _is(word, _FOLDER):
            folder, index, _ = _option(args, index, _FOLDER)
        elif word == "--worktree":
            unseen = "a new worktree"
        elif name in _WITH_VALUE:
            index += "=" not in word
        elif word.startswith("-") and word != "-" and word not in _ALONE:
            raise NotKnown(f"{name} is an option it does not know")
        elif not word.startswith("-") and command in ("", "exec", "e"):
            if not command and word in _OTHER_COMMANDS:
                return NOTHING_TO_DO
            if word in _RESUMES:
                unseen = "a resumed session"
            command = word if word in _RUNS_AGENT and not command else "prompt"
        index += 1
    return Launch(((flag,) if flag else ()) + configured, place, prefix, profile, folder, unseen)


__all__ = ["NOTHING_TO_DO", "Launch", "NotKnown", "read"]
