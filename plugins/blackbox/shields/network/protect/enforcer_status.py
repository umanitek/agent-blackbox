"""Network Shield's enforcer as the card and the app see it: the state the helper's reports left
(``network-shield/state.json``), read back — is it running, what is in effect, what it blocked.

Split from :mod:`.enforcement` (which writes that state from each report and builds the plan) so
each stays under the size alarm; :mod:`.enforcement` re-exports these names, so callers are unchanged.

Usage::

    summary()["dns_active"]       # the card's and the app's view of the enforcer
    recent_blocks(50), top_blocked(20)
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from ....kernel import constants, system_helper
from ....kernel.bounded_files import read_json_object
from .. import mode as mode_module
from ..monitor import remote_access, watch

#: A report older than this means the enforcer is not running any more.
STALE_AFTER_SECONDS = 180


def _state_path() -> Path:
    return constants.blackbox_home() / "network-shield" / "state.json"


def read_state() -> dict[str, Any]:
    """The stored state (empty when the enforcer never reported)."""
    return read_json_object(_state_path()) or {}


def summary(state: Optional[Mapping[str, Any]] = None, now: Optional[float] = None,
            wanted: Optional[Iterable[str]] = None, installed: Optional[bool] = None) -> dict[str, Any]:
    """The enforcer's status for the card and the app: is it running, and what it blocked.

    A protection is active only while the person's settings want it (*wanted*: the protections
    switched on now) AND a fresh report says it is in effect; the helper is installed only while its
    service definition is in place (*installed*). WHY (LES-166): a report up to 3 minutes old said
    DNS Shield and the firewall were active after they were switched off, and "installed, running"
    after the helper was removed: "on" read back, not measured (FIX-0566)."""
    state = read_state() if state is None else state
    now = time.time() if now is None else now
    wanted = frozenset(mode_module.protections(mode_module.current()) if wanted is None else wanted)
    installed = system_helper.installed() if installed is None else installed
    enforcer = state.get("enforcer") or {}
    fresh = installed and bool(enforcer) and now - float(enforcer.get("reported_at", 0)) < STALE_AFTER_SECONDS

    def active(protection: str, flag: str) -> bool:
        return fresh and protection in wanted and bool(enforcer.get(flag))
    return {
        "installed": installed,
        "running": fresh and bool(enforcer.get("running")),
        "dns_active": active(mode_module.DNS, "dns_active"),
        "firewall_active": active(mode_module.FIREWALL, "firewall_active"),
        "cut_active": active(mode_module.CUT, "cut_active"),
        "ssh_lockdown_active": active(mode_module.SSH_LOCKDOWN, "ssh_lockdown_active"),
        # Lock remote access is reported in the helper's remote-watch part (its own freshness).
        "remote_lock_active": remote_access.lock_active(now),
        # Why a protection is not applied, as the helper said (fresh reports only; helper/PLAN.md).
        "errors": {name: result["error"] for name, result in (enforcer.get("protections") or {}).items()
                   if fresh and not result.get("applied") and result.get("error")},
        # The helper's own health (fresh reports only): how it authenticated, its last error,
        # whether pf is really enabled and its resolver answers (None = it did not say).
        "auth": enforcer.get("auth") if fresh else None,
        "last_error": enforcer.get("last_error") if fresh else None,
        "pf_enabled": enforcer.get("pf_enabled") if fresh else None,
        "resolver_ok": enforcer.get("resolver_ok") if fresh else None,
        "cut_total": watch.cut_total(),
        "reported_at": enforcer.get("reported_at"),
        "queries": state.get("queries", 0),
        "firewall_dropped": state.get("firewall_dropped", 0),
        "blocked_total": state.get("blocked_total", 0),
    }


def remote_lock_error(wanted: bool) -> str:
    """Why Lock remote access, saved on (*wanted*), can not be in force: no helper, a quiet one, or what the helper
    said failed. "" while it is in force, not wanted, or only not taken by the helper yet (BB-375)."""
    status = summary()
    if not wanted or status["remote_lock_active"]:
        return ""
    if not status["installed"]:
        return "the system protection helper is not installed"
    if not status["running"]:
        return "the system protection helper is not reporting"
    return str(status["errors"].get("remote_lock") or "")


def recent_blocks(limit: int = 100) -> list[dict[str, Any]]:
    """The latest refused names, newest first."""
    return list(read_state().get("recent", []))[:max(0, limit)]


def top_blocked(limit: int = 20) -> list[dict[str, Any]]:
    """The most often refused names, busiest first."""
    counts = read_state().get("counts", {})
    return [{"domain": name, **entry} for name, entry in list(counts.items())[:max(0, limit)]]


__all__ = ["STALE_AFTER_SECONDS", "read_state", "recent_blocks", "remote_lock_error", "summary", "top_blocked"]
