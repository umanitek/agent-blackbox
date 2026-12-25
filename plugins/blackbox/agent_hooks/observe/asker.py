"""Which process is asking the dashboard, from the connection it came in on — and whether it is a real web browser.

WHY (reviews of the browser-pairing fix, HIGH): any local program could start a browser pairing and,
if the person typed their password at a prompt that did not say who asked, take the dashboard's
change token. Then a binary an agent built and NAMED firefox, started detached, paired: the name and
path were the whole check. A pairing is now tied to the PROCESS holding the client end of the
connection (the kernel's answer, as the hook sender proof reads it, DEC-144), and it is a browser
only by what an agent can not make: on macOS the running code's SIGNATURE (Apple's anchor for Safari
and WebKit, the maker's team for the others), on Linux a system install only root can change
(``platform.browser_signer``). WebKit's network process serves every app's web view, an agent's own
included, so it counts only for the app macOS holds responsible for it, judged the same way
(``platform.responsible_pid``). No agent may be among the asker's parents. The prompt names the signer.

A real browser run for a program to drive (remote debugging, headless, Marionette, Playwright's pipes,
an injected library) may not pair either (:data:`AUTOMATION_FLAGS`, :data:`AUTOMATION_VARIABLES`, read
across its process tree and the process answering for it).

A browser run inside an AI agent's sandbox scope may not pair (Linux: the scope survives setsid, a double
fork and nohup; :func:`agent_scope_of`), nor one on a profile that is not the browser's own
(:data:`PROFILE_FLAGS`; those folders are refused to agents' writes).

What this can not tell (stated): a REAL browser on its own profile that an agent started detached through
the system's launcher (``open -a``) with no automation flag — and on Linux, one an UNSANDBOXED agent
detached (it has no scope, and no agent is left in its ancestry). The person's pairing code is the fix for
that (with the founder). The prompt naming it, one open pairing at a time and a cool-down keep that
visible and slow.

Usage::

    asker = who_asks(client_port, dashboard_port)
    asker.may_pair     # a real browser, not started by an agent
    asker.label        # "Google Chrome (pid 812)" / "python3 (pid 4410)" / "an unknown program"
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Optional

from ...kernel import protected_defaults
from ...kernel.bounded_files import read_small_text
from .. import observe   # the package's own ancestry and classify (this module is loaded after it)
from . import platform


@dataclass(frozen=True)
class Asker:
    """The process asking: *pid* (0 = could not tell), its kernel *program* path, the browser *signer*
    that vouches for it ("" when none), the *agent* id it descends from ("" when none) and whether its
    parents could be *read* (an ancestry this system can not answer is never taken as "no agent")."""

    pid: int
    program: str
    signer: str
    agent: str
    read: bool = True
    automated: str = ""   # the automation flag or injection variable its process tree runs with ("" = none)
    scope: str = ""       # the AI agent's sandbox scope it runs in (Linux), "" when none
    cwd: str = ""         # the asking process's own working folder ("" when not known): what it may name files under
    started: Optional[float] = None   # when that process started, read in the same lookup that found it (None: unread)
    #: The agent among the parents of the process the OS holds responsible for this one (macOS: the app that
    #: launched it, ``platform.responsible_pid``), "" when none or when that process is this one.
    responsible_agent: str = ""

    @property
    def placed(self) -> bool:
        """Whether this process was found and every signal about it could be read (its parents, its responsible
        process's parents, its sandbox scope): only a placed process may be told apart from an agent's."""
        return bool(self.pid) and self.read

    @property
    def acting_agent(self) -> str:
        """The AI agent this process acts for, by ANY signal that ties it to one ("" when none, or not placed).

        WHY three signals, each surviving what the one before does not (the security review's HIGH on S1):
        the agent among the parents (``agent``) is lost when the child detaches — a double fork, nohup, setsid,
        ``launchctl submit``, ``open``/``osascript`` through Terminal, ``systemd-run``; the agent among the
        responsible process's parents (``responsible_agent``, macOS) survives a fork chain an agent's APP launched,
        since macOS keeps the app responsible; the sandbox scope (``scope``, Linux's cgroup) survives every fork,
        setsid and nohup and can not be left from inside the sandbox (LES-154). The scope names no catalogue
        agent, so the scope itself names it. What none survives (stated): an UNSANDBOXED agent on Linux that
        detached, and on macOS a child launchd or Terminal runs for an agent started from a terminal."""
        if not self.placed:
            return ""
        return self.agent or self.responsible_agent or self.scope

    @property
    def browser(self) -> bool:
        return bool(self.signer)

    @property
    def may_pair(self) -> bool:
        """A real browser no agent is tied to, by the one rule (:attr:`acting_agent`), run for no program to drive."""
        return self.placed and self.browser and not self.acting_agent and not self.automated

    @property
    def label(self) -> str:
        if not self.pid:
            return "an unknown program"
        return f"{self.signer or os.path.basename(self.program) or 'a program'} (pid {self.pid})"

    @property
    def why_not(self) -> str:
        """Why this asker may not pair ("" when it may)."""
        if not self.pid:
            return "Blackbox could not tell which program asked"
        if self.agent:
            return f"{self.label} was started by an AI agent ({self.agent})"
        if self.responsible_agent:
            return f"{self.label} was launched for an AI agent ({self.responsible_agent})"
        if self.scope:
            return f"{self.label} runs inside an AI agent's sandbox ({self.scope})"
        if not self.read:
            return f"Blackbox could not read which programs started {self.label}"
        if self.automated:
            what = "on a profile Blackbox does not know" if "profile" in self.automated else "in automation mode"
            return f"{self.label} runs {what} ({self.automated}): a program may be driving it"
        return "" if self.browser else f"{self.label} is not a web browser signed by its maker"


def signer_of(pid: int) -> str:
    """The browser that vouches for *pid*: its own signer, and — when another process answers for it
    (WebKit's network process, a browser's helper) — that one's, which must be a browser, never WebKit."""
    own = platform.browser_signer(pid)
    if not own:
        return ""
    responsible = platform.responsible_pid(pid)
    vouching = own if responsible == pid else platform.browser_signer(responsible)
    return vouching if vouching != "WebKit" else ""


#: A browser run for a program to drive (G2.3: DevTools, Marionette, Playwright's pipes, WebDriver) — the
#: flag's name before any ``=`` — and the variables that make one, or that inject code into it.
AUTOMATION_FLAGS = frozenset({"--remote-debugging-port", "--remote-debugging-pipe", "--remote-debugging-address",
                              "--remote-debugging-socket-name", "--headless", "--enable-automation", "--marionette",
                              "-marionette", "--remote-allow-origins", "-juggler", "-juggler-pipe", "--juggler-pipe",
                              "-remote-debugging-port", "--start-debugger-server", "-start-debugger-server",
                              "--test-type", "--remote-debugger-port", "--load-extension", "--disable-extensions-except"})
#: The flags that name the profile a browser runs on (review of 4910c1aa14): Chromium's ``--user-data-dir`` must be
#: EXACTLY one of the browsers' own folders (the person's profiles are picked with ``--profile-directory``), Firefox's
#: ``-profile`` a profile directly in one, ``-P <name>`` one Firefox's own ``profiles.ini`` lists there. Those
#: folders and lists are refused to agents' writes (``protected_defaults.BROWSER_PROFILE_PLACES``), so nothing an
#: agent made passes.
PROFILE_FLAGS = frozenset({"--user-data-dir", "-profile", "--profile", "-P"})
#: The variables that load code into a program (a browser, the companion app): allowed only as the person's login
#: session set them. WHY the library paths (DYLD_LIBRARY_PATH, DYLD_FRAMEWORK_PATH, Linux's LD_LIBRARY_PATH): a
#: library found first in a folder the caller names is loaded as surely as one a preload names (the 1.10 security
#: sweep, finding 4; LD_LIBRARY_PATH from the Linux desktop round). A snap browser's own launcher sets LD_PRELOAD
#: and LD_LIBRARY_PATH on every start: ``platform.package_preload`` tells those values apart.
INJECTION_VARIABLES = frozenset({"LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
                                 "DYLD_FRAMEWORK_PATH"})
AUTOMATION_VARIABLES = ("MOZ_MARIONETTE", "MOZ_AUTOMATION", "MOZ_REMOTE_SETTINGS_DEVTOOLS", "LD_PRELOAD", "LD_AUDIT",
                        "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH")


def _real(path: str) -> str:
    return os.path.realpath(os.path.expanduser(path))


def _roots(engine_roots: tuple[str, ...]) -> set[str]:
    return {_real(root) for root in engine_roots}


def _own_profile(flag: str, value: str) -> bool:
    """Whether *value* of the profile *flag* is the browser's own (see :data:`PROFILE_FLAGS`)."""
    if flag == "--user-data-dir":
        return _real(value) in _roots(protected_defaults.BROWSER_PROFILE_ROOTS)
    path = _firefox_profile_named(value) if flag == "-P" else value
    return bool(path) and os.path.dirname(_real(path)) in _roots(protected_defaults.BROWSER_PROFILE_ROOTS)


#: The most bytes of a ``profiles.ini`` read (a person's list is a few hundred).
_MAX_PROFILES_INI = 65536


def _firefox_profile_named(name: str) -> str:
    """The folder Firefox's own ``profiles.ini`` lists for profile *name* ("" when none does)."""
    for listed in protected_defaults.FIREFOX_PROFILE_INIS:
        ini = _real(listed)
        text = read_small_text(ini, _MAX_PROFILES_INI) or ""
        for section in re.split(r"(?m)^[^\S\n]*\[", text):
            fields = dict(line.split("=", 1) for line in section.splitlines() if "=" in line)
            fields = {key.strip(): value.strip() for key, value in fields.items()}
            if fields.get("Name") == name and fields.get("Path"):
                relative = fields.get("IsRelative", "1") != "0"
                return os.path.join(os.path.dirname(ini), fields["Path"]) if relative else fields["Path"]
    return ""


#: A profile flag and its value, up to the next flag: a command line read from the process table is one
#: string, and a profile path holds spaces (``Application Support``, ``Profile 2``). The space before the next flag is
#: read from where it starts, never again from its middle.
_PROFILE = re.compile(r"(?:^|\s)(--user-data-dir|--profile|-profile|-P)(?:=|\s++)(.+?)(?=(?:(?<!\s)|(?<==\s))\s+--?[A-Za-z]|$)")


def _profile_elsewhere(command: str) -> str:
    """The profile flag in *command* whose profile is not the browser's own ("" = none). ``-P`` alone opens
    Firefox's own profile manager: the person picks there."""
    for found in _PROFILE.finditer(command):
        value = found.group(2).strip().strip("'\"")
        if value.startswith("-"):
            continue
        if not _own_profile(found.group(1), value):
            return f"{found.group(1)} not one of the browser's own profiles"
    return ""


def _set_by_login_session(pid: int, name: str, value: str) -> bool:
    """True when *value* of *name* is what the person's login session leader carries (gtk3-nocsd, mangohud)."""
    try:
        leader = os.getsid(pid)
    except (OSError, AttributeError):
        return False
    return leader > 0 and leader != pid and platform.process_variable(leader, name) == value


def automation_of(pids: list[int], commands: list[str]) -> str:
    """The automation flag, the extension flag or the outside profile in any of *commands* (the asker's
    process tree), or the automation variable — or an injection variable neither the login session nor the
    program's own package set (``platform.package_preload``: a snap's own read-only library) — in any of
    *pids*; "" when none is."""
    for command in commands:
        words = command.split()
        flag = next((word.split("=", 1)[0] for word in words if word.split("=", 1)[0] in AUTOMATION_FLAGS), "")
        if flag or (flag := _profile_elsewhere(command)):
            return flag
    for pid in dict.fromkeys(pids):
        for name in AUTOMATION_VARIABLES:
            value = platform.process_variable(pid, name)
            if value and not (name in INJECTION_VARIABLES and (_set_by_login_session(pid, name, value)
                                                               or platform.package_preload(pid, name, value))):
                return name
    return ""


def who_asks(client_port: int, server_port: int) -> Asker:
    """The process holding the client end of the connection from *client_port* to *server_port*."""
    pid = platform.connection_owner(int(client_port), int(server_port)) if client_port and server_port else None
    return process_asker(int(pid or 0))


def process_asker(pid: int) -> Asker:
    """*pid* judged as :func:`who_asks` judges a connection's owner: its program, signer, the agent among its parents,
    whether they could be read, its automation and its agent sandbox scope (``Asker(0, …)`` for no process)."""
    if not pid:
        return Asker(0, "", "", "")
    # WHY at once: a check that pins this process by its start time (the companion app's, AO3) must hold the start
    # time of the process the connection named, not of whatever holds the pid a moment later.
    started = _create_time(pid)
    chain = observe.ancestry(pid)
    agent = _agent_among(chain)
    responsible = platform.responsible_pid(pid)
    theirs = observe.ancestry(responsible) if responsible != pid else chain
    commands = [proc.command for proc in (chain or {}).values()] + [" ".join(platform.process_argv(responsible))]
    automated = automation_of([pid, responsible, *(chain or {})], commands)
    scope, scope_read = agent_scope_of([pid, responsible])
    # WHY the top: {} is a process gone before its parents were read, None a system that can not answer, and a walk
    # that stopped at its limit has not read the parents above it — none of them places the process.
    read = observe.reached_the_top(chain) and observe.reached_the_top(theirs) and scope_read
    return Asker(pid, platform.process_path(pid), signer_of(pid), agent, read=read, automated=automated, scope=scope,
                 cwd=platform.process_cwd(pid), started=started,
                 responsible_agent=_agent_among(theirs) if responsible != pid else "")


def _agent_among(chain: Optional[dict[int, observe.Proc]]) -> str:
    """The catalogue id of the first agent among *chain*'s processes ("" when none, or nothing was read)."""
    return next((host.id for proc in (chain or {}).values() if (host := observe.classify(proc.command)) is not None), "")


def session_process(sender: Any, agent: str) -> tuple[int, Optional[float]]:
    """The *agent* process a session-start hook belongs to, and when it started (``(0, None)`` when no process holds
    *sender*'s connection). Found while the hook's request is still open, through the process holding the connection's
    client end (the hook) and its parents (``observe.agent_of``); the hook itself only when no parent is that agent.

    WHY the agent and not the hook (security review K8, re-review M): the OS is asked later, on the recorder thread,
    when the short-lived hook may have exited (COULD_NOT_TELL, which Block mode refuses); the agent process is inside
    the same sandbox (the launcher execs it in place) and lives for the whole session."""
    hook = platform.connection_owner(int(sender.sender_port), int(sender.dashboard_port)) \
        if sender is not None and sender.sender_port and sender.dashboard_port else None
    if not hook:
        return 0, None
    chain = observe.ancestry(int(hook))
    if chain is None:   # an OS that cannot read one process's parents: the whole list
        chain = observe.read_table()
    pid = (observe.agent_of(chain, int(hook), agent) if agent else 0) or int(hook)
    return pid, _create_time(pid)


def _create_time(pid: int) -> Optional[float]:
    """*pid*'s start time as psutil gives it, or None when it is gone or unreadable: the ONE definition
    (``shields.files.sandbox.platform.sandbox_check.process_started``, security review L1; a test holds the two equal),
    restated here because this package may not import the shields."""
    try:
        import psutil
        return psutil.Process(pid).create_time()
    except Exception:   # health: allow BLE001 -- gone or unreadable: could not tell
        return None


def process_started(pid: int) -> Optional[float]:
    """When process *pid* started, or None when it is gone or unreadable: :func:`_create_time`, the one definition, for
    a caller that pins a pid across a check (the approvals routes: the companion app's running code, AO1)."""
    return _create_time(pid)


def launch_folder(pid: int, agent: str) -> str:
    """The working folder of the *agent* process that *pid* belongs to (``observe.agent_of``: the nearest ancestor that is
    that agent): where the agent was started, "" when no such process is found. A broker judges a request there, never
    in a folder the request names (security review B2)."""
    chain = observe.ancestry(pid) or {}
    top = observe.agent_of(chain, pid, agent) if agent else 0
    return platform.process_cwd(top) if top else ""


def agent_scope_of(pids: list[int]) -> tuple[str, bool]:
    """The agent sandbox scope any of *pids* runs in, and whether every one could be read. A child keeps its
    agent's scope through setsid, a double fork and nohup (Linux's cgroup, ``agent_scope``); an OS with
    no scope answers "not-supported" and is read as none (an agent run WITHOUT the sandbox has no scope
    either: there only the ancestry ties its browser to it)."""
    for pid in dict.fromkeys(pids):
        scope = platform.agent_scope(pid)
        if scope is None:
            return "", False
        if scope and not scope.startswith("not-supported"):
            return scope, True
    return "", True


__all__ = ["AUTOMATION_FLAGS", "AUTOMATION_VARIABLES", "INJECTION_VARIABLES", "PROFILE_FLAGS", "Asker", "agent_scope_of", "automation_of", "launch_folder", "process_started", "session_process", "signer_of", "who_asks"]
