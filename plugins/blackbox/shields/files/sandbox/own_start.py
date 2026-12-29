"""What an agent program looks for by itself each time it starts, refused by the sandbox: nobody asked for it (BB-401).

WHY: OpenCode reads ``~/.aws/credentials`` and asks three local ports for a model server at every start. The sandbox rightly
refuses all four, and each was a notice: about 45 in four minutes, with the real refusals lost among them. Such a refusal is
still recorded (the finding's ``own_start`` field names the agent) and still refused; only its notice is left out
(``notify.wording.finding``).

A refusal counts as that only when ALL of these hold, else it is told like any other:

- the kernel's log names the agent's own program, not one it started;
- what was refused is one of the few things listed here for that agent;
- the launcher recorded a start of that agent, by its own profile's digest, at most :data:`START_SECONDS` before. Agents can
  not write those records (``layout.started_dir``). No record, or a profile rendered anew since: told.

Limit: the kernel gives the program's name only. Within those seconds, one of exactly these accesses by a tool that runs
inside OpenCode's own process, or by a program an agent named ``opencode``, is refused and recorded without a notice. A tool
call that names the keys is still checked by the agent's hook, with its own finding and notice.

Usage::

    looked_for_by("opencode", "127.0.0.1:11434", ts)    # "opencode", or "" when it is not its own start
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from . import layout, profiles

#: How long after its start an agent still looks for these. WHY 30 s: its server alone may take 15 s to answer.
START_SECONDS = 30
#: The refusal's time is in whole seconds, the start's is not.
_CLOCK_SECONDS = 1
_LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


@dataclass(frozen=True)
class OwnLook:
    """What one agent looks for: *program* as the kernel names it, *files* below the home folder, local *ports*."""

    program: str
    files: tuple[str, ...]
    ports: tuple[str, ...]


#: Per agent, as seen on real starts (BB-401): OpenCode's cloud keys, and LM Studio, a local model server and Ollama.
LOOKS = {"opencode": OwnLook("opencode", (".aws/credentials",), ("1234", "8000", "11434"))}


def _listed(look: OwnLook, target: str) -> bool:
    if target.startswith("/"):
        home = os.path.realpath(os.path.expanduser("~"))
        return os.path.realpath(target) in {os.path.join(home, name) for name in look.files}
    host, _, port = target.rpartition(":")
    return host in _LOOPBACK and port in look.ports


def _started(agent: str, ts: float) -> bool:
    """Whether the launcher recorded a start of *agent*, in a profile of its own, just before *ts*."""
    digests = profiles.digests_for(agent) - {profiles.digest_of(str(layout.profile_path()))}   # the shared policy names no agent
    try:
        recent = [entry.read_text(encoding="utf-8-sig").split() for entry in layout.started_dir().iterdir()
                  if -_CLOCK_SECONDS <= ts - entry.stat().st_mtime <= START_SECONDS]
    except (OSError, UnicodeDecodeError):
        return False   # could not tell: told
    return any(len(words) > 1 and words[1] in digests for words in recent)   # "<pid> <profile digest>"


def looked_for_by(program: str, target: str, ts: float) -> str:
    """The agent whose own start asked for *target* (a path, or ``host:port``) at *ts* as *program*; "" for any other refusal."""
    for agent, look in LOOKS.items():
        if program == look.program and _listed(look, target) and _started(agent, ts):
            return agent
    return ""


__all__ = ["LOOKS", "START_SECONDS", "OwnLook", "looked_for_by"]
