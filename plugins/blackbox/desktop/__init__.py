"""Blackbox inside Hermes Desktop: what the Hermes Desktop half shows, and the live alert it hears.

Hermes Desktop loads a plugin's ``desktop/plugin.js`` (this folder) as a native part of the app
and reaches the plugin's backend through ``/api/plugins/blackbox/…`` (``dashboard/plugin_api.py``).
This module is the one door both use — a Facade over the config, the ruleset and the findings log:

- :func:`status_payload` — protection at a glance for the status bar and the page header (the page's
  findings list reads the dashboard's own findings, through :func:`dashboard_link`);
- :func:`dashboard_link` — the one :class:`~.dashboard_link.DashboardLink` the Hermes Desktop routes forward
  the dashboard's own API through (every other panel: threat graph, Trader Shield, agents, settings);
- :func:`long_calls` — the assistant turn and Playground tests, which outlast Hermes Desktop's 30 s request
  limit: started in the background and read back by id (``long_calls.py``);
- :func:`readiness_status` / :func:`start_setup` — where the machine is between plugin install and synced, and
  the page's "Set up Blackbox" button (``readiness.py``: one owned ``hermes blackbox setup`` run);
- :func:`set_mode` — the page's Audit / Block switch: Block saved at once (``kernel.settings.write_settings``),
  Audit through the dashboard's gated ``/api/settings`` (it waits for the person); reached only through
  Hermes Desktop's authenticated route;
- :func:`announce_findings` — called by the hook right after findings are recorded; pushes one
  ``plugin.blackbox.finding`` event per checked action to every connected Hermes Desktop window (Observer).

One action is one alert and one row: several rules can match the same tool call (the built-in
``.env`` rule and a protected path, KI-469), and a person reacts to the action, so the page shows
its most severe finding and says how many more matched (``more``), and today's counts count actions.

The alert carries what a person needs to react — title, severity, category, the tool, blocked or
flagged — and never the evidence, the command, its arguments or any matched text: those stay in the
local log, which the page reads from the dashboard on this machine only.

Fail-open throughout: a Hermes without plugin events, a ruleset that cannot load, or an unreadable
log gives a calm answer, never an exception into the hook or the Hermes Desktop app.

    from plugins.blackbox import desktop
    desktop.status_payload()            # {"mode": "audit", "blockSeverity": …, "today": {...}, "dashboardUrl": …}
    desktop.announce_findings("pre_tool_call", finding_dicts, {"decision": "block"})
"""

from __future__ import annotations

import logging
import sys
import threading
import time
from typing import Any, Optional, TypedDict
from collections.abc import Mapping, Sequence

from .. import audit, ruleset
from ..kernel import settings
from ..kernel.config import load_blackbox_config, mode_answer
from ..kernel.constants import SEVERITY_RANK
from . import readiness as readiness_mod
from .dashboard_link import DashboardLink
from .long_calls import LongCalls

logger = logging.getLogger(__name__)

#: The catalog name: Hermes namespaces the event as ``plugin.<PLUGIN_ID>.<event>``.
PLUGIN_ID = "blackbox"
FINDING_EVENT = "finding"
_DAY_SECONDS = 86_400


class FindingAlert(TypedDict):
    """One checked action as the Hermes Desktop alert and list show it: its most severe finding, and how
    many more findings the same action matched. No evidence, command or matched text."""

    time: float
    title: str
    severity: str
    category: str
    tool: str
    outcome: str      # "blocked" | "flagged"
    sandbox: bool     # a Playground test, not a real agent action
    more: int         # other findings the same action matched


def _outcome(detail: Mapping[str, Any]) -> str:
    return "blocked" if str(detail.get("decision") or "") == "block" else "flagged"


def _most_severe(findings: Sequence[Mapping[str, Any]]) -> Mapping[str, Any]:
    return max(findings, key=lambda finding: SEVERITY_RANK.get(str(finding.get("severity") or ""), -1))


def _alert(findings: Sequence[Mapping[str, Any]], detail: Mapping[str, Any], when: float,
           sandbox: bool) -> FindingAlert:
    finding = _most_severe(findings)
    return FindingAlert(
        time=float(finding.get("ts") or when),
        title=str(finding.get("title") or finding.get("identifier") or "Threat")[:160],
        severity=str(finding.get("severity") or "unknown")[:16],
        category=str(finding.get("category") or "")[:32],
        tool=str(finding.get("tool_name") or detail.get("tool_name") or "")[:64],
        outcome=_outcome(detail),
        sandbox=sandbox,
        more=len(findings) - 1,
    )


#: Hermes's window server: the process that holds the Hermes Desktop windows' connections has it loaded.
_WINDOW_SERVER = "tui_gateway.server"


def _broadcast() -> Any:
    """Hermes's ``broadcast_plugin_event``, or None where no window can be connected: a process without the window
    server, or a Hermes that has no plugin events. WHY never load it here (BB-177): the broadcast imports it, and it
    makes ``sys.stdout`` the error stream for the whole process, so ``hermes chat -Q`` lost its answer."""
    if _WINDOW_SERVER not in sys.modules:
        return None
    try:
        from hermes_cli.plugin_events import broadcast_plugin_event
    except ImportError:
        return None
    return broadcast_plugin_event


def announce_findings(event: str, findings: Sequence[Mapping[str, Any]], detail: Mapping[str, Any]) -> None:
    """Tell every connected Hermes Desktop window about *findings* just recorded for *event*. Fail-open."""
    broadcast = _broadcast() if findings else None
    if broadcast is None:
        return
    try:
        broadcast(PLUGIN_ID, FINDING_EVENT, dict(_alert(findings, detail or {}, time.time(), audit.in_sandbox_run())))
    except Exception as exc:   # health: allow BLE001 -- the hook boundary is fail-open: a Hermes Desktop alert must never break the agent's tool call
        logger.warning("blackbox: Hermes Desktop alert not sent: %s", exc)


def _rows(limit: int) -> list[dict[str, Any]]:
    try:
        return audit.read_findings(limit=limit)
    except Exception as exc:   # health: allow BLE001 -- an unreadable log is an empty list on the page, never an error
        logger.warning("blackbox: findings unreadable for Hermes Desktop: %s", exc)
        return []


def _rows_since(since: float) -> list[dict[str, Any]]:
    """Every finding row stamped at or after *since*, newest first — however many there are (the
    page's list cap never limits a count). The log is newest first, so the cut is the first older row."""
    try:
        rows = _rows(audit.count_findings())   # both read the one cached parse of the logs
    except Exception as exc:   # health: allow BLE001 -- an unreadable log counts as empty on the page
        logger.warning("blackbox: findings unreadable for Hermes Desktop: %s", exc)
        return []
    newer = next((index for index, row in enumerate(rows) if float(row.get("ts") or 0) < since), len(rows))
    return rows[:newer]


def _action_key(row: Mapping[str, Any]) -> tuple[Any, ...]:
    """Findings of one checked action share the record's time, event and session (one row per finding)."""
    return (row.get("ts"), row.get("event"), row.get("session_id"))


def _actions(rows: Sequence[Mapping[str, Any]]) -> list[FindingAlert]:
    """One alert per checked action, newest first (the log is already newest first).

    ``audit.read_findings`` rows are flat: each is one finding (``identifier``, ``title``, ``severity``,
    ``category``, ``tool_name``) with its record's ``ts``, ``event``, ``session_id`` and the hook's
    ``decision`` beside it.
    """
    grouped: dict[tuple[Any, ...], list[Mapping[str, Any]]] = {}
    for row in rows:
        grouped.setdefault(_action_key(row), []).append(row)
    # Playground tests are recorded in the sandbox folder's own log (audit.sandbox_run), never this one.
    return [_alert(group, group[0], float(group[0].get("ts") or 0), sandbox=False) for group in grouped.values()]


def status_payload() -> dict[str, Any]:
    """Protection at a glance — exactly what the status bar and the page header read (polled every
    4 s, so nothing here loads the ruleset): mode, block severity, today's checked actions with
    findings and how many were blocked, the local dashboard's address."""
    cfg = load_blackbox_config()
    since = time.time() - _DAY_SECONDS
    today = [action for action in _actions(_rows_since(since)) if action["time"] >= since]
    return {
        "mode": mode_answer(cfg),   # "starting" until the saved settings were read, never a guessed "audit"
        "blockSeverity": cfg.block_severity,
        "today": {
            "findings": len(today),
            "blocked": sum(1 for item in today if item["outcome"] == "blocked"),
        },
        "dashboardUrl": f"http://127.0.0.1:{cfg.dashboard_port}/",
    }


class _LinkHolder:
    """Keeps one DashboardLink, and the LongCalls riding on it, per dashboard port (a setting that can change)."""

    def __init__(self) -> None:
        self._link: Optional[DashboardLink] = None
        self._calls: Optional[LongCalls] = None
        self._port: Optional[int] = None
        self._lock = threading.Lock()

    def _current(self, port: int) -> tuple[DashboardLink, LongCalls]:
        with self._lock:
            if self._link is None or self._calls is None or self._port != port:
                self._link, self._port = DashboardLink(port), port
                self._calls = LongCalls(self._link)
            return self._link, self._calls

    def get(self, port: int) -> DashboardLink:
        return self._current(port)[0]

    def calls(self, port: int) -> LongCalls:
        return self._current(port)[1]


_links = _LinkHolder()


def dashboard_link() -> DashboardLink:
    """The link to this machine's dashboard, on the configured ``dashboard_port``."""
    return _links.get(int(load_blackbox_config().dashboard_port))


def long_calls() -> LongCalls:
    """The dashboard calls that outlast Hermes Desktop's 30 s request limit (``long_calls.py``), on the same link."""
    return _links.calls(int(load_blackbox_config().dashboard_port))


MODES = ("audit", "block")
#: The strongest mode: switching to it never weakens protection, so it needs no one's confirmation.
STRONGEST_MODE = "block"


def set_mode(mode: str) -> dict[str, Any]:
    """Switch Blackbox to *mode* (``audit`` or ``block``) for the person at the Hermes Desktop page.

    Returns ``{"ok": bool, "mode": <the mode now in force>, "errors": [...]}``, plus ``"approval"``
    (the held request) when the change waits for the person; nothing is written on an unknown mode.

    Block applies at once (strengthening is never delayed). Audit turns protection down, so it
    goes through the dashboard's own ``POST /api/settings`` (:func:`dashboard_link`), where the
    approvals gate holds it until the person confirms — the same answer the dashboard's Settings
    gives. WHY not :func:`approvals.reasons` here: the held request must live in the dashboard's
    one store, where the companion app and the password prompt answer it. No dashboard running →
    refused, never applied unconfirmed.
    """
    wanted = str(mode or "").strip().lower()
    if wanted not in MODES:
        return {"ok": False, "mode": load_blackbox_config().mode, "errors": [f"mode must be one of {', '.join(MODES)}"]}
    if wanted == STRONGEST_MODE:
        with audit.protection_log.mode_switch("hermes-desktop"):
            result = settings.write_settings({"mode": wanted})
        return {"ok": bool(result.get("ok")), "mode": load_blackbox_config().mode, "errors": list(result.get("errors") or [])}
    answer = dashboard_link().forward("POST", "api/settings", "", {"mode": wanted})
    body = answer.body if isinstance(answer.body, dict) else {}
    errors = [str(error) for error in body.get("errors") or ([body["error"]] if body.get("error") else [])]
    reply: dict[str, Any] = {"ok": answer.status == 200 and bool(body.get("ok")), "mode": load_blackbox_config().mode,
                             "errors": errors}
    if isinstance(body.get("approval"), dict):
        reply["approval"] = body["approval"]
    if not reply["ok"] and not errors:
        reply["errors"] = ["the Blackbox dashboard did not save the change"]
    return reply


#: Stages in which the page offers setup; once the node is installed and answering, setup is done.
_SETUP_STAGES = ("setup-needed", "setup-failed", "starting")


def _verified_rules(cfg: Any) -> Optional[int]:
    """Compiled rules from the verified graph only, None when the ruleset cannot be read. Community
    reports are left out: they only ever flag, and two of them once read as "2 verified rules
    protect you now" (and as a finished first sync) on a node that had no verified rule yet."""
    try:
        return ruleset.get(cfg).verified_rule_count()
    except Exception as exc:   # health: allow BLE001 -- a ruleset that cannot load reads as "unknown", never an error
        logger.warning("blackbox: ruleset unreadable for Hermes Desktop: %s", exc)
        return None


def readiness_status() -> dict[str, Any]:
    """Where this machine is between plugin install and synced: stage, setup steps, node, dashboard,
    sync (shape: :func:`.readiness.readiness_payload`); ``rules`` counts verified rules only."""
    return readiness_mod.readiness_payload(lambda: _verified_rules(load_blackbox_config()), dashboard_link())


def start_setup(protect_new_agents: Optional[bool] = None) -> dict[str, Any]:
    """Start ``hermes blackbox setup`` for the person at the Hermes Desktop page. Refused while a run is
    going or once setup is done (``{"started": False, "reason": ...}``). *protect_new_agents* is
    the page's switch: True protects every agent now and later, False only this Hermes home,
    None (not asked) the same as False."""
    stage = readiness_status().get("stage")
    if stage not in _SETUP_STAGES:
        return {"started": False, "reason": f"nothing to set up (Blackbox is {stage})"}
    return readiness_mod.start_setup(protect_new_agents=protect_new_agents)


__all__ = ["FINDING_EVENT", "MODES", "PLUGIN_ID", "FindingAlert", "announce_findings", "findings_payload", "long_calls", "readiness_status",
           "set_mode", "start_setup", "status_payload"]
