"""Resolve per-action graph rules and preserve explicit degraded-read evidence; and what Block mode
does when the graph could not tell about a package install (:func:`held`, FIX-0619).

A lookup that could not tell — the verified rules still loading after an install, a start or a
restart, or the graph store slow, busy or down — used to read as "clean": in Block mode a
graph-listed package installed in that window with no finding (BB-LINUX-033; the first minute
after each start). Could-not-tell is never clean (LES-159). Detection now raises a MEDIUM
``package-unchecked`` finding in every mode (``detection.detectors``); here, in Block mode, the
person's ``unchecked-packages`` permission decides it:

* ``allow`` — flagged only (the guard's :func:`~.hooks._permitted` lets it through);
* ``ask`` (the default) — the person is asked to allow this install once, from Blackbox's
  dashboard or companion; the call is refused until they do, and their one grant lets the next
  identical install through. Requests live in the dashboard process, so this applies to the agents
  it judges (the coding agents, OpenClaw); Hermes judges in its own process, where nobody would see
  the question, so there it is refused as on ``block``;
* ``block`` (or a setting that can not be read) — refused until the check works again.

The person's ``shell-startup`` permission on ``ask`` (DEC-261: the files are open by default, the person may protect
them) is decided the same way (:func:`asked_shell_startup`): the edit is refused and the person is asked once, shown
what it writes; their grant lets the identical retry through. Hermes refuses it as on ``block``, for the same reason.

Usage::

    held(findings, permissions, agent, folder)                  # the unchecked findings that refuse this call
    asked_shell_startup(findings, permissions, agent, folder)   # less the shell startup edits allowed once
"""
import logging
from .. import audit, detection, ruleset, shields
from ..kernel import action_context, agent_hosts, constants
from ..kernel.config import reads_graph_directly

logger = logging.getLogger(__name__)


#: The note on a verdict judged where the rule map can not be read (an agent's sandbox: the map is closed to agents,
#: and the hook judges a call itself only while the engine does not answer): the local checks alone ran.
JUDGED_WITHOUT_GRAPH = "judged without the threat graph: the rule map can not be read here (the local checks ran)"


def detection_rules(cfg, tool_name, args):
    from .. import killlist
    if getattr(cfg, 'detection_backend', 'legacy-cache') == "legacy-cache":
        if not ruleset.map_readable():   # never read as "no rules", and no refresh started from inside a sandbox
            return _unread_map(killlist), {"backend": "legacy-cache", "unread": JUDGED_WITHOUT_GRAPH}
        return ruleset.get(cfg), {"backend": "legacy-cache"}
    from ..ruleset import read_for_action
    if not reads_graph_directly(cfg):
        from ..ruleset import DetectionRead
        read = DetectionRead(ruleset.Ruleset(), code="INVALID_DETECTION_BACKEND")
    else:
        read = read_for_action(cfg, tool_name, args)
    if read.state != "available":
        # Preserve the existing fail-open host policy, but never record a
        # failed graph check as a successful clean scan. Local checks still run.
        try:
            audit.record(event="protection_degraded", detail=read.evidence())
        except Exception:
            logger.exception("blackbox: could not record degraded graph protection")
        logger.warning("blackbox: graph protection degraded (%s); local checks remain active", read.code)
        try:
            previous = killlist.LastGoodStore().current()
            read.rules.kill_list = previous.as_cache() if previous is not None else {}
        except Exception:
            logger.exception("blackbox: could not load last known trusted rules")
    ruleset.pulse(cfg)
    return read.rules, read.evidence()

def _unread_map(killlist) -> "ruleset.UnreadMap":
    """The rules where the map can not be read: every lookup could-not-tell (DEC-392), and the curators' last good
    kill list, which is no rule map and still refuses what it lists."""
    unread = ruleset.UnreadMap()
    try:
        previous = killlist.LastGoodStore().current()
        unread.kill_list = previous.as_cache() if previous is not None else {}
    except Exception:   # health: allow BLE001 -- a kill list that can not be read is logged; the lookups still refuse
        logger.exception("blackbox: could not load the last known kill list")
    return unread


#: ``Finding.fields`` key: the person's permission that let a finding through (its audit row shows it).
ALLOWED_BY_PERMISSION = "allowed_by_permission"
#: What the agent is told while the person has been asked (added to the finding's advice).
WAITING_ADVICE = ("Blackbox asked the person to allow this install once; tell them, and run it again after they allow it — "
                  "or once the check is back.")
REFUSED_ADVICE = "Run it again once the check is back, or ask the person to install it themselves."
#: What the agent is told when the hook's own runner judged the install (nobody there can be asked; decided 2026-12-24).
HERE_ADVICE = "Blackbox could not check this install right now; run it again once Blackbox answers."


def held(findings: list[detection.Finding], permissions: shields.HookPermissions, agent: str, folder: str) -> list[detection.Finding]:
    """The ``package-unchecked`` findings among *findings* that refuse this call in Block mode (the
    ones a permission on ``allow`` let through are already gone). One the person allowed once is
    marked with that permission and passes."""
    out = []
    for finding in findings:
        if finding.matched != constants.UNCHECKED_PACKAGE:
            continue
        if action_context.judged_here():   # the hook's own runner: no question reaches the person from here
            finding.advice = HERE_ADVICE
            out.append(finding)
            continue
        permission = permissions.asking(finding.matched)
        if permission and agent != agent_hosts.HERMES_ID:
            # The request names every package and is bound to THIS command (its digest): one "allow once"
            # can not let a longer list or another registry through (pentest 2026-12-03).
            what = f"install {finding.evidence} (not checked) #{finding.fields.get('call', '')}"
            decision = shields.ask_once(permission, agent, agent, folder, what, show_whole=True)
            if decision == shields.ASK_ALLOWED:
                finding.fields[ALLOWED_BY_PERMISSION] = permission
                continue
            finding.advice = WAITING_ADVICE if decision == shields.ASK_WAITING else REFUSED_ADVICE
        else:
            finding.advice = REFUSED_ADVICE
        out.append(finding)
    return out


#: What the agent is told while the person is asked about its edit of a shell startup file.
SHELL_WAITING_ADVICE = ("Blackbox asked the person to allow this edit of a shell startup file; tell them, and run it again "
                        "after they allow it.")


#: What the agent is told when the hook's own runner judged the edit (nobody there can be asked; decided 2026-12-24).
SHELL_HERE_ADVICE = "Blackbox could not check this edit right now; run it again once Blackbox answers."


def asked_shell_startup(findings: list[detection.Finding], permissions: shields.HookPermissions, agent: str,
                        folder: str) -> list[detection.Finding]:
    """*findings* less the shell startup edits the person allowed once (each marked with the permission); every other
    one stays and refuses, the person asked about it when ``shell-startup`` asks. The request names the edit's whole
    text (secret values already redacted) and binds this very edit: a grant never lets a different one through."""
    out = []
    for finding in findings:
        permission = permissions.asking(finding.matched) if finding.matched == detection.SHELL_STARTUP else ""
        if permission and action_context.judged_here():   # the hook's own runner: no question reaches the person
            finding.advice = SHELL_HERE_ADVICE
        elif permission and agent != agent_hosts.HERMES_ID:
            what = f"edit a shell startup file: {finding.fields.get(detection.SHELL_CHANGE, '')}"
            decision = shields.ask_once(permission, agent, agent, folder, what, show_whole=True)
            if decision == shields.ASK_ALLOWED:
                finding.fields[ALLOWED_BY_PERMISSION] = permission
                continue
            if decision == shields.ASK_WAITING:
                finding.advice = SHELL_WAITING_ADVICE
        out.append(finding)
    return out
