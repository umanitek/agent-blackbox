"""Whether an agent's process really runs inside Blackbox's Linux sandbox (``blackbox-sandbox``), asked by the dashboard
at the agent's session start: :func:`process_is_sandboxed` (DEC-265's guard; the security review of the 1.9.1 everyday
sandbox, §H and §J). It catches every way an agent was started around the launcher: an alias, a function, ``ZDOTDIR``
or a PATH written into a shell startup file, whoever won the race against the restore.

SANDBOXED needs ALL of these:

* the agent's own marks: ``NoNewPrivs: 1``, and a user AND a mount namespace other than the asker's;
* the LAUNCHER among its ancestors (parents followed, at most :data:`MAX_ANCESTORS`): a process whose program
  (``/proc/<pid>/exe``) is the installed launcher, held by root — a copy the person could change is not it;
* that launcher run on a policy Blackbox rendered: its ``--policy`` file sits in Blackbox's sandbox folder and the
  digest COMPUTED FROM ITS TEXT at check time (``profiles.verified_digest``, the one formula: never its marker line,
  L2) is one of the caller's *digests* (``profiles.render_signed``, the caller's to give: the
  launcher reads any policy the person's processes can write, LES-154);
* with a cgroup scope (``blackbox-agents.slice/blackbox-agent-<digest12>-<id>.scope``): the scope's digest is that
  policy's, and the scope's leader is that launcher (it sits in the same scope). A run without a scope (no user
  systemd, cgroup v1) is judged by the launcher alone (J3: never a false HIGH).

WHY the launcher and the digest (J2, High): every mark alone — the scope's name (``systemd-run --user --scope``), the
namespaces (``unshare``), no_new_privs (``setpriv``) — can be made by a line in a shell start file. One missing is
NOT_SANDBOXED. Whatever can not be read — the process is gone, hidepid, a field missing, a launcher root does not
hold — is COULD_NOT_TELL, never SANDBOXED (LES-159); so is an asker with no_new_privs itself (no reference), a caller
with no digests, and a caller with no start time, a pid whose start time is not the one the caller saw (``sandbox_check.same_process``), or whose kernel start ticks change while asking (J3: a pid reused
is another process).

Stated residual: the policy FILE the launcher read is the person's to write. The text is judged at check time, so a
looser text that only claims Blackbox's digest fails (L2); a process of the person's that starts the launcher on a
looser text and puts Blackbox's text back before the check is not caught. Closing that needs policies the person can
not write (the root helper's), which the launcher does not read today (next helper release).

Usage::

    answer = process_is_sandboxed(agent_pid, digests={profiles.digest_of(path)}, started=start_time_seen)
    if not answer.sandboxed:
        ...
"""

from __future__ import annotations

import os
import re
from collections.abc import Collection
from typing import Optional

from ...posix_scripts import RUN_INFIX
from .......kernel.root_owned import held_by_root
from ...sandbox_check import SandboxCheck, same_process
from ..launchers import ONCE_SUFFIX
from ..profile import PROFILE_SUFFIX, SANDBOX

#: Where the kernel shows processes.
PROC = "/proc"
#: The slice and scope the launcher runs every agent in (``scope.rs`` ``SLICE`` / ``UNIT_PREFIX``); group 1 the digest.
AGENT_SCOPE = re.compile(r"/blackbox-agents\.slice/blackbox-agent-([0-9a-z]+)-[0-9a-f]+\.scope$")
#: The digest characters a scope's name carries (``scope.rs`` ``DIGEST_CHARS``).
SCOPE_DIGEST_CHARS = 12
#: How many parents are followed looking for the launcher (the launcher, its namespace child, a shell or two).
MAX_ANCESTORS = 32
#: The most read of a status, stat, cgroup or cmdline (all small).
MAX_READ = 16 * 1024



def _read(path: str) -> Optional[str]:
    """The file's text as the kernel wrote it. Its lines end at ``\\n`` only: ``splitlines()`` would also cut inside a name."""
    try:
        with open(path, encoding="utf-8-sig", errors="replace", newline="") as handle:
            return handle.read(MAX_READ)
    except OSError:
        return None


def _field(proc: str, pid: int, name: str) -> Optional[str]:
    """The first word of field *name* in ``/proc/<pid>/status``, read on its own line only (None when absent or empty).
    WHY a per-line parse, not a pattern: whitespace in a multi-line pattern crosses lines, and an empty field then read
    the next line's word as its value (the linear-patterns standard)."""
    for line in (_read(f"{proc}/{pid}/status") or "").split("\n"):
        key, colon, value = line.partition(":")
        if colon and key == name:
            words = value.split()
            return words[0] if words else None
    return None


def _started(proc: str, pid: int) -> Optional[int]:
    """The start time (``/proc/<pid>/stat`` field 22, after the name in brackets, which may hold any character)."""
    stat = _read(f"{proc}/{pid}/stat") or ""
    fields = stat[stat.rfind(")") + 1:].split()
    return int(fields[19]) if ")" in stat and len(fields) > 19 and fields[19].isdigit() else None


def _cgroup(proc: str, pid: int) -> Optional[str]:
    text = _read(f"{proc}/{pid}/cgroup")
    if text is None:
        return None
    unified = [line.split(":", 2)[2] for line in text.split("\n") if line.startswith("0::")]
    return unified[0] if unified else ""


def _namespace(proc: str, pid: int, kind: str) -> Optional[str]:
    try:
        return os.readlink(f"{proc}/{pid}/ns/{kind}")
    except OSError:
        return None


def _argv(proc: str, pid: int) -> list[str]:
    return [word for word in (_read(f"{proc}/{pid}/cmdline") or "").split("\0") if word]


def _agents_named_by(policy: str) -> list[str]:
    """The agent names a policy's path can belong to — ``<agent>.policy``, ``<agent>.once.policy``,
    ``<agent>.run.<pid>.policy``, a project profile in ``profiles/<agent>/`` — and "" (the shared profile): the names
    its digest may include. A wrong name only computes a digest that is not among Blackbox's, so trying them is safe."""
    name, parent = os.path.basename(policy), os.path.basename(os.path.dirname(policy))
    stem = name[: -len(ONCE_SUFFIX)] if name.endswith(ONCE_SUFFIX) else name[: -len(PROFILE_SUFFIX)] if name.endswith(PROFILE_SUFFIX) else ""
    return list(dict.fromkeys((stem.split(RUN_INFIX, 1)[0], parent, "")))


def _policy_digest(argv: list[str], policy_folder: str, digests: frozenset[str]) -> Optional[str]:
    """The digest computed from the text of the policy the launcher was run on, when that policy is in *policy_folder*
    and its text is one Blackbox rendered (for the agent its path names, or the shared profile): one of *digests*.
    "" when it is not; None when it can not be read whole."""
    policy = argv[argv.index("--policy") + 1] if "--policy" in argv[:-1] else ""
    real, folder = os.path.realpath(policy), os.path.realpath(policy_folder)
    if not policy or os.path.commonpath([real, folder]) != folder:
        return ""
    if not os.path.isfile(real):
        return None
    from .... import profiles   # late: profiles renders through this platform (one formula, DEC-PENDING-de4b5b)
    computed = [profiles.verified_digest(real, name) for name in _agents_named_by(policy)]
    return next((digest for digest in computed if digest and digest in digests), "")


def _launcher_of(proc: str, pid: int, launcher: str) -> Optional[int]:
    """The nearest ancestor of *pid* whose program is *launcher* run with a policy: its pid, 0 when there is none, None
    when a parent could not be read."""
    real_launcher, seen = os.path.realpath(launcher), set()
    current = pid
    for _ in range(MAX_ANCESTORS):
        parent = _field(proc, current, "PPid")
        if parent is None or not parent.isdigit():
            return None
        current = int(parent)
        if current <= 1 or current in seen:
            return 0
        seen.add(current)
        try:
            program = os.path.realpath(os.readlink(f"{proc}/{current}/exe"))
        except OSError:
            continue   # a process of another user (or gone): not ours to read, the walk goes on
        if program == real_launcher and "--policy" in _argv(proc, current):
            return current   # the launcher's own namespace child, a fork, may carry no arguments of its own
    return 0


def _judge(pid: int, reference: int, digests: frozenset[str], proc: str, launcher: str, policy_folder: str) -> SandboxCheck:
    marks = [_field(proc, pid, "NoNewPrivs"), _namespace(proc, pid, "user"), _namespace(proc, pid, "mnt"), _cgroup(proc, pid)]
    asker = [_field(proc, reference, "NoNewPrivs"), _namespace(proc, reference, "user"), _namespace(proc, reference, "mnt")]
    if None in marks or None in asker or asker[0] != "0" or not digests:
        return SandboxCheck.COULD_NOT_TELL
    nnp, user, mnt, cgroup = marks
    if nnp != "1" or user == asker[1] or mnt == asker[2]:
        return SandboxCheck.NOT_SANDBOXED
    if not held_by_root(launcher):
        return SandboxCheck.COULD_NOT_TELL
    found = _launcher_of(proc, pid, launcher)
    if found is None:
        return SandboxCheck.COULD_NOT_TELL
    digest = _policy_digest(_argv(proc, found), policy_folder, digests) if found else ""
    if digest is None:
        return SandboxCheck.COULD_NOT_TELL
    if not digest:
        return SandboxCheck.NOT_SANDBOXED
    scope = AGENT_SCOPE.search(cgroup or "")
    if scope and (scope.group(1) != digest[:SCOPE_DIGEST_CHARS] or _cgroup(proc, found) != cgroup):
        return SandboxCheck.NOT_SANDBOXED   # a scope someone else made, or one whose leader is not this launcher
    return SandboxCheck.SANDBOXED


def process_is_sandboxed(pid: int, reference_pid: Optional[int] = None, *, digests: Collection[str] = (),
                         started: Optional[float] = None, proc: str = PROC, launcher: str = SANDBOX,
                         policy_folder: str = "") -> SandboxCheck:
    """Whether *pid* runs inside Blackbox's sandbox (see the module doc), judged against *reference_pid* (default: this
    process, the dashboard). *digests*: the policy digests Blackbox rendered for this agent (none: COULD_NOT_TELL).
    *started*: the start time the caller saw for *pid* (``sandbox_check.process_started``), checked by
    ``sandbox_check.same_process`` (none: COULD_NOT_TELL); the kernel's own start ticks are read before and after the
    judging too, so a pid reused while it is being judged is never judged. *policy_folder*:
    Blackbox's sandbox folder (default: this person's). *proc* and *launcher* are for tests."""
    reference_pid = os.getpid() if reference_pid is None else reference_pid
    if not all(type(each) is int and each > 0 for each in (pid, reference_pid)):
        return SandboxCheck.COULD_NOT_TELL
    if not policy_folder:
        from .......kernel import constants   # late: the default folder only
        policy_folder = str(constants.blackbox_home() / "sandbox")
    before = _started(proc, pid)   # the kernel's own ticks, read again after the judging
    if before is None or not same_process(pid, started):   # the ONE start-time rule (sandbox_check)
        return SandboxCheck.COULD_NOT_TELL
    answer = _judge(pid, reference_pid, frozenset(digests), proc, launcher, policy_folder)
    return answer if _started(proc, pid) == before else SandboxCheck.COULD_NOT_TELL


__all__ = ["AGENT_SCOPE", "MAX_ANCESTORS", "process_is_sandboxed"]
