"""Homebrew for sandboxed agents: Blackbox installs for them (founder decision, 2026-11-23, KI-593).

Homebrew runs each install inside its own sandbox, and macOS will not start a second sandbox
inside one (``sandbox_apply: Operation not permitted``), so ``brew install`` can not work inside
Blackbox's agent sandbox. Instead, Blackbox installs FOR the agent.

Pattern: **Command** + **Broker**. Inside the sandbox, ``brew`` (first on the sandboxed PATH only,
:func:`install_shim`) is a shim. ``brew install|upgrade|reinstall|uninstall …`` (``--cask`` too)
becomes a request, the argv alone, which the shim's client (``client.py``) sends to the broker.
Every other ``brew`` command (``list``, ``info``, ``search``, ``--version``, ``outdated``, ``deps``)
runs as it is, read-only, inside the sandbox.

The broker is the person's own Blackbox dashboard process: ``POST
/api/shields/file-shield/api/brew``, then ``GET …/brew-job`` for the output. WHY there and not
a new daemon: it already runs as the person (never root), outside the sandbox, on loopback only,
behind the session token and the approval gate. A second per-user service would be one more
process, port and credential to keep, for no extra isolation. For each request it:

1. decides by the sandbox permission ``homebrew`` (``sandbox.permissions``) for the agent that
   asked, in the folder it asked from: ``allow`` (the default: allow and notify), ``block``, or
   ``ask`` — the person is asked (Allow once / Always for this agent here / Keep blocked); the
   client waits while the question is open (423) and the broker runs the request once it is
   allowed. Until the person sets the permission, the older ``agent_packages.installs``
   (:data:`SETTING`: off / ask / allow) is read as its everywhere rule;
2. validates the argv (``request.parse``: names only, official taps only, a short list of flags);
3. answers with a job at once; the job checks each name against the threat graph as a package
   action (``brew install <name>``, the guard's one tool-call verdict through
   ``ShieldContext.tool_call_verdict``). A name any rule matches is refused (the job's
   ``refused``), and so is every name when the verdict can not be asked (fail closed). WHY in the
   job (KI-632): the verdict asks the graph's local store, slow while the first sync loads it;
4. then runs the FIXED argv ``<brew> <verb> [--cask|--formula] <names>`` as the person, with a clean
   environment (``jobs``), and streams the output back;
5. records the run in the audit log (``agent-sandbox``, ``package_install``) and alerts the person
   (File Shield's alerts, :func:`alerts`).

Loosening the setting (``off`` → ``ask`` → ``allow``) turns protection down and waits for the
person's approval (:func:`setting_weakening`, registered with ``approvals`` by the dashboard).

**Security cost:** Homebrew's own install scripts run outside the sandbox, with the person's rights,
the same as when the person runs ``brew`` (``jobs``).

Usage::

    install_shim(tools_folder)                  # the shim + client, at each sandbox sync
    API_WRITES["brew"](context, {"argv": ["install", "tree"]})   # {"job": "…"}
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Mapping

from ..... import audit
from .....kernel import agent_hosts, constants, engine_link, persistence_places, settings as kernel_settings, threat_ids
from .....kernel.bounded_files import atomic_write, read_small_text
from .....kernel.config import load_blackbox_config, shield_entry
from ....shield_api import ShieldApiError, ShieldContext
from .. import permissions, platform
from . import jobs, managers
from .request import BrewRequest, Refused, parse

__all__ = ["API_READS", "API_WRITES", "PERMISSION", "SETTING", "WAITING", "alerts", "install_shim", "installs", "job_read", "jobs",
           "setting_weakening"]

#: The config section and key: ``plugins.entries.blackbox.agent_packages.installs``.
SECTION, SETTING = "agent_packages", "installs"
ALLOW, ASK, OFF = "allow", "ask", "off"
CHOICES = (OFF, ASK, ALLOW)   # most protective first
DEFAULT = ALLOW
CLIENT_NAME = "brew-client.py"
#: A finding of this source is a guess (a look-alike name), not a rule that lists the package.
HEURISTIC = "heuristic"
_CLIENT = Path(__file__).with_name("client.py")
logger = logging.getLogger(__name__)


def installs() -> str:
    """The older setting as stored: ``allow`` (default), ``ask`` or ``off`` (read as the everywhere
    rule of the ``homebrew`` permission until one is set; :func:`setting_weakening` judges it)."""
    section = shield_entry().get(SECTION)
    value = section.get(SETTING) if isinstance(section, Mapping) else None
    return value if value in CHOICES else DEFAULT


def validate_section(raw: Any, errors: list[str]) -> dict[str, Any]:
    """The settings writer's validator for ``agent_packages`` (``kernel.settings.SECTION_VALIDATORS``)."""
    if not isinstance(raw, Mapping) or set(raw) - {SETTING} or raw.get(SETTING, DEFAULT) not in CHOICES:
        errors.append(f"{SECTION}.{SETTING} must be one of: {', '.join(CHOICES)}")
        return {}
    return {SETTING: raw[SETTING]} if SETTING in raw else {}


def setting_weakening(raw: Any) -> list[str]:
    """Why a change of ``agent_packages`` turns protection down (``approvals.SECTION_JUDGES``)."""
    wanted = raw.get(SETTING) if isinstance(raw, Mapping) else None
    if wanted not in CHOICES or CHOICES.index(wanted) <= CHOICES.index(installs()):
        return []
    return [f"Let AI agents install packages with Homebrew outside the sandbox ({'ask you each time' if wanted == ASK else 'without asking'})"]


kernel_settings.SECTION_VALIDATORS[SECTION] = validate_section


#: The broker's answer while the person has not answered the request yet: the client asks again.
WAITING = 423
PERMISSION = "homebrew"
MAX_CWD_CHARS = 1024


def _request(body: Mapping[str, Any]) -> BrewRequest:
    # The brew words, the asking process's pid (who asked, never what runs: KI-605) and its working
    # folder (which project's rule decides; the agent can cd anywhere, so this is no weaker).
    if set(body) - {"argv", "pid", "cwd"}:
        raise Refused("a request carries the brew words only")
    return parse(body.get("argv") or [])


def _folder(body: Mapping[str, Any]) -> str:
    cwd = body.get("cwd")
    return os.path.realpath(cwd) if isinstance(cwd, str) and cwd.startswith("/") and len(cwd) <= MAX_CWD_CHARS \
        and "\x00" not in cwd else ""


def _decide(context: ShieldContext, body: Mapping[str, Any], request: jobs.Request, permission: str = PERMISSION) -> Any:
    """*permission*'s decision for the asking agent; raises when it is not ALLOWED; answers the asker."""
    owner = _asker(context, body)
    agent, instance = (owner.agent, owner.instance) if owner is not None else ("", "")
    pid = body.get("pid")
    decision = permissions.broker_decision(permission, agent, instance, _folder(body), request.shown(),
                                           pid if isinstance(pid, int) and not isinstance(pid, bool) else 0)
    if decision == permissions.WAITING:
        raise ShieldApiError(WAITING, "Blackbox asked you whether this agent may run it; it runs once you allow it.")
    if decision == permissions.REFUSED:
        raise ShieldApiError(403, f"{request.tool} installs by this AI agent are blocked in Blackbox's sandbox permissions; "
                                  "run it in your own terminal.")
    return owner


#: A finding of the person's watch list (``watch.CATEGORY``; shields can not import ``watch``, which
#: builds on shields — a test holds the two equal) and a finding that only flags. WHY (KI-699, macOS
#: round R8): a package only on the WATCH list was refused here as "a threat rule lists this
#: package", breaking watch-first (watch, count, then decide). A watch rule only counts; one the
#: person promoted to block refuses through the verdict's own decision, as any blocking rule does.
WATCH_CATEGORY, FLAG_ONLY = "watch", "flag-only"


def _listed(context: ShieldContext, request: jobs.Request, agent: str = "") -> list[str]:
    """The names a threat rule — or a blocking rule — matches as a package action, judged as *agent*
    (the one the job is for) asked it; every name when it can not be asked."""
    listed, unchecked = _refusals(context, request, agent)
    return listed + unchecked


def _refusals(context: ShieldContext, request: jobs.Request, agent: str = "") -> tuple[list[str], list[str]]:
    """``(names a threat or blocking rule matches, names refused only because the threat graph could
    not be asked about them)``. A ``package-unchecked`` finding is no threat rule: it refuses only
    when the verdict itself does (Block mode, the person's ``unchecked-packages`` permission; FIX-0619)."""
    if request.verb == "uninstall":
        return [], []
    judge = context.tool_call_verdict
    if judge is None:
        return list(request.names) or ["(the threat graph can not be asked)"], []
    listed: list[str] = []
    unchecked: list[str] = []
    for name in request.names:
        try:
            verdict = judge("terminal", {"command": request.check_command(name)}, agent=agent)
        except Exception:   # health: allow BLE001 -- the verdict could not be asked: fail closed
            listed.append(name)
            continue
        rules = [found for found in verdict.get("findings") or [] if found.get("source") not in
                 (HEURISTIC, constants.UNCHECKED_PACKAGE, threat_ids.package_rules.VERSION_UNKNOWN)   # no version named: it only flags (BB-315)
                 and found.get("category") != WATCH_CATEGORY and found.get("kind") != FLAG_ONLY]
        blocked, blocking = verdict.get("decision") == "block", set(verdict.get("blocked") or [])
        only_unchecked = blocked and {str(found.get("matched") or "") for found in verdict.get("findings") or []
                                      if found.get("identifier") in blocking} == {constants.UNCHECKED_PACKAGE}
        if rules or (blocked and not only_unchecked):
            listed.append(name)
        elif only_unchecked:
            unchecked.append(name)
    return listed, unchecked


def _threat_check(context: ShieldContext, request: jobs.Request, owner: Any = None) -> jobs.Check:
    """The job's check (:func:`jobs.start`): the refusal when a threat rule lists a name, else "";
    judged for *owner*'s agent (the asker), so a watch rule's hit names it, never the host (FIX-0609, KI-708)."""
    agent = str(getattr(owner, "agent", "") or "")

    def check() -> str:
        listed, unchecked = _refusals(context, request, agent)
        if listed:
            return f"{', '.join(listed)}: a threat rule lists this package, so Blackbox will not install it"
        return (f"{', '.join(unchecked)}: Blackbox could not check this package against the threat graph yet; "
                "allow it once from Blackbox or try again once the check is back") if unchecked else ""
    return check


def _brew(context: ShieldContext, body: Mapping[str, Any]) -> dict[str, Any]:
    try:
        request = _request(body)
    except Refused as why:
        raise ShieldApiError(400, str(why)) from None
    owner = _decide(context, body, request)
    brew = jobs.brew_path()
    if not brew:
        raise ShieldApiError(404, "Homebrew is not installed on this Mac.")
    job = jobs.start(request, brew, done=_record, owner=owner, check=_threat_check(context, request, owner))
    return {"job": job.id, "command": request.shown()}


#: The global-installs permission (``npm i -g``, ``pipx install`` … — :mod:`.managers`).
GLOBAL_PERMISSION = "global-installs"
#: Where a package manager is looked for FIRST — the places the person's own shell finds it — then
#: on the dashboard's PATH (Blackbox's folders never). WHY first (KI-648, security round 7): the
#: dashboard runs on a Homebrew KEG's node (``/opt/homebrew/opt/node@24/bin`` first on its PATH), so
#: ``npm install -g`` ran that keg's npm and installed into ``Cellar/node@24/…/lib/node_modules`` —
#: inside a folder only brew may change, and not on the person's PATH.
MANAGER_PATHS = platform.MANAGER_FOLDERS
#: Homebrew's prefixes: a folder in one of their kegs (``<prefix>/Cellar/<formula>/…``,
#: ``<prefix>/opt/<formula>/…``) is never where a global install's program is taken from.
BREW_PREFIXES = persistence_places.HOMEBREW_PREFIXES


def _in_a_keg(folder: str) -> bool:
    """True when *folder* lies in a Homebrew keg (its Cellar or its ``opt`` links)."""
    normal = os.path.normpath(folder)
    return any(normal.startswith(f"{prefix}/Cellar/") or normal.startswith(f"{prefix}/opt/") for prefix in BREW_PREFIXES)


def manager_path(program: str) -> str:
    """The person's *program* ("" when none): in the places their shell finds it first
    (:data:`MANAGER_PATHS`), then on the dashboard's PATH — never in Blackbox's own folders (the
    shims live there) nor in a Homebrew keg (:func:`_in_a_keg`)."""
    own = os.path.realpath(str(constants.blackbox_home()))
    home = os.path.expanduser("~")
    folders = [place.replace("{home}", home) for place in MANAGER_PATHS] + nvm_folders(home)
    folders += [part for part in os.environ.get("PATH", "").split(os.pathsep) if part.startswith("/")]
    safe = [folder for folder in dict.fromkeys(folders) if not os.path.realpath(folder).startswith(own) and not _in_a_keg(folder)]
    return shutil.which(program, path=os.pathsep.join(safe)) or ""


#: Where nvm keeps the Node versions it installed, and the alias the person's shell starts with.
NVM_VERSIONS, NVM_DEFAULT = ".nvm/versions/node", ".nvm/alias/default"


def _version_key(name: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", name)[:3])


def nvm_folders(home: str) -> list[str]:
    """The ``bin`` of the Node version the person's shell gets from nvm ([] without nvm): the one
    nvm's ``default`` alias names (``22``, ``v22.23.5``), else the newest installed. WHY (BB-LINUX-004,
    FIX-0611): on Linux most people's npm lives only there, so the broker found none."""
    root = os.path.join(home, NVM_VERSIONS)
    try:
        versions = sorted((name for name in os.listdir(root) if os.path.isdir(os.path.join(root, name, "bin"))),
                          key=_version_key, reverse=True)
    except OSError:
        return []
    alias = (read_small_text(os.path.join(home, NVM_DEFAULT), 256) or "").strip().lstrip("v")
    wanted = alias if re.fullmatch(r"\d+(?:\.\d+){0,2}", alias) else ""
    chosen = next((name for name in versions if wanted and (name.lstrip("v") == wanted
                                                          or name.lstrip("v").startswith(wanted + "."))), "")
    return [os.path.join(root, chosen or versions[0], "bin")] if versions else []


#: An npmrc line that sets the global prefix.
_NPM_PREFIX_LINE = re.compile(r"^[^\S\n]*prefix\s*=", re.MULTILINE)


def npm_prefix(program: str) -> str:
    """The global prefix npm is run with ("" = npm's own): Homebrew's prefix for an npm in
    ``<prefix>/bin``, unless the person set their own in ``~/.npmrc`` — so a global install lands in
    ``<prefix>/lib/node_modules`` with its program linked into ``<prefix>/bin``, where the person's
    own ``npm i -g`` puts it, and never inside the node keg npm belongs to (KI-648)."""
    folder = os.path.dirname(program)
    prefix = next((each for each in BREW_PREFIXES if folder == f"{each}/bin"), "")
    if not prefix or os.path.basename(program) != "npm":
        return ""
    own = read_small_text(os.path.join(os.path.expanduser("~"), ".npmrc"), 64 * 1024) or ""
    return "" if _NPM_PREFIX_LINE.search(own) else prefix


def _install(context: ShieldContext, body: Mapping[str, Any]) -> dict[str, Any]:
    """``install`` ``{"manager", "argv", "pid", "cwd"}``: a global install, decided by ``global-installs``."""
    if set(body) - {"manager", "argv", "pid", "cwd"}:
        raise ShieldApiError(400, "a request carries the manager and its words only")
    try:
        request = managers.parse(str(body.get("manager") or ""), body.get("argv") or [])
    except Refused as why:
        raise ShieldApiError(400, str(why)) from None
    owner = _decide(context, body, request, GLOBAL_PERMISSION)
    program = manager_path(managers.MANAGERS[request.manager].program)
    if not program:
        raise ShieldApiError(404, f"{request.tool} is not installed on this Mac.")
    env = jobs.manager_environment(program)
    if npm_prefix(program):
        env["npm_config_prefix"] = npm_prefix(program)
    job = jobs.start(request, program, done=_record, owner=owner, env=env,
                     check=_threat_check(context, request, owner))
    return {"job": job.id, "command": request.shown()}


def _asker(context: ShieldContext, body: Mapping[str, Any]) -> Any:
    """The agent instance whose process asked: the one holding the request's connection
    (``platform.connection_pid``; the body's ``pid`` is the agent's to choose and is never believed
    — review 2026-11-26, finding 6). KI-605: the notice said "for an AI agent", naming none. None
    when not known — never guessed."""
    pid = platform.connection_pid(context.peer)
    if context.owner_of_pid is None or pid <= 1:
        return None
    try:
        return context.owner_of_pid(pid)
    except Exception:   # health: allow BLE001 -- the install goes ahead; the notice then names no agent
        logger.debug("blackbox: the asking agent of a brew run could not be found", exc_info=True)
        return None


def _who(job: jobs.Job) -> str:
    """``for Claude Code in s4-br1`` (or ``for an AI agent`` when the asker is not known)."""
    owner = job.owner
    if owner is None:
        return "for an AI agent"
    name = agent_hosts.BY_ID[owner.agent].name if owner.agent in agent_hosts.BY_ID else owner.agent or "an AI agent"
    return f"for {name}" + (f" in {owner.folder}" if owner.folder else "")


def job_read(_context: ShieldContext, query: Mapping[str, str]) -> dict[str, Any]:
    """A job's output from line ``from`` on: ``{lines, next, done, exit[, refused]}`` (brew, install
    and brokered-action jobs alike: the client follows each the same way)."""
    job = jobs.get(str(query.get("job") or ""))
    if job is None:
        raise ShieldApiError(404, "no such install")
    try:
        start = max(0, int(query.get("from") or 0))
    except ValueError:
        start = 0
    lines, next_line, done, code = job.since(start)
    return {"lines": lines, "next": next_line, "done": done, "exit": code, **({"refused": job.refused} if job.refused else {})}


def _record(job: jobs.Job) -> None:
    """The audit row of a finished run (local only; the names, the verb, the exit code and the
    names Homebrew left as they were)."""
    _, _, _, code = job.since(0)
    unchanged = list(job.unchanged())   # Homebrew left these as they were (KI-639)
    try:
        owner = job.owner
        audit.record_for(audit.SANDBOX_RECORDER, event="package_install", workspace=getattr(owner, "folder", "") or "",
                         detail={"command": job.request.shown(), "exit": code, "job": job.id,
                                 **({"unchanged": unchanged} if unchanged else {}),
                                 **({"agent": owner.agent, "session_id": owner.instance} if owner is not None else {})})
    except Exception:   # health: allow BLE001 -- the install happened; a failed record is logged
        logger.warning("blackbox: a brokered brew run was not recorded", exc_info=True)


def alerts() -> list[dict[str, Any]]:
    """One alert per brokered run that ended: ``{key, ts, ok, text}`` (File Shield words them).
    None for a refused run (nothing ran) nor for one that changed nothing: every name it was asked
    for Homebrew said it left as it was (``Warning: tree 2.3.2 is already installed``, KI-639)."""
    rows = []
    for job in jobs.recent():
        _, _, done, code = job.since(0)
        changed = job.changed()
        if isinstance(job.request, jobs.ActionRequest):
            continue   # a brokered action: recorded by its broker, no install notice
        if done and not job.refused and not (code == 0 and job.request.names and not changed):
            verb = {"install": "installed", "upgrade": "upgraded", "reinstall": "reinstalled", "uninstall": "uninstalled"}[job.request.verb]
            what = ", ".join(changed if code == 0 else job.request.names) or "every package"
            rows.append({"key": f"package-install:{job.id}", "ts": job.started, "ok": code == 0,
                         "text": (f"Blackbox {verb} {what} with {job.request.tool} {_who(job)}." if code == 0 else
                                  f"{job.request.tool} could not finish `{job.request.shown()}` {_who(job)}."),
                         **({"agent": job.owner.agent, "instance": job.owner.instance} if job.owner is not None else {})})
    return rows


API_WRITES = {"brew": _brew, "install": _install}
API_READS = {"brew-job": job_read, "install-job": job_read}


def install_shim(tools: Path, dashboard_url: str = "") -> None:
    """The ``brew`` shim, the package managers' shims and their client in the sandbox's tools folder (first on the sandboxed PATH
    only), talking to this Blackbox's dashboard (*dashboard_url*, by default its configured port);
    nothing when this OS has no shim (``platform.brew_shim`` answers "")."""
    url = dashboard_url or f"http://127.0.0.1:{load_blackbox_config().dashboard_port}"
    shim = platform.brew_shim(str(tools), engine_link.stable(sys.executable), url)
    if not shim or not tools.is_dir():
        return
    client = read_small_text(str(_CLIENT), 256 * 1024) or ""
    managed = platform.manager_shims(str(tools), engine_link.stable(sys.executable), url)   # global installs (sandbox permission global-installs)
    for path, text in ((tools / CLIENT_NAME, client), (tools / "brew", shim), *((tools / name, text) for name, text in managed.items())):
        if read_small_text(str(path), 256 * 1024) != text or not os.access(path, os.X_OK):
            atomic_write(path, text, mode=0o755)
