"""The engine's Network Shield page entries (engine SDK A4, design §20; DEC-298): the page's reads as the public
records, and its writes through the approval gate. ``Engine.network`` is this module.

Usage::

    engine.network.system(); engine.network.traffic(); engine.network.ssh()
    engine.network.lists(); engine.network.remote()
    engine.network.end_session(models.SessionEnd(session_id)); engine.network.block_address(models.AddressBlock(ip))
    outcome = engine.network.unblock("203.0.113.9")     # an Outcome: applied, or held for the person (428)

Each read is exactly the Network Shield endpoint the page calls (``shields.front.network_read``), its answer read into
a record here — keeping what the page shows, never a key's public text, a file path, a pid or a command. Each write is
judged by Network Shield's own rule of what turns protection down (``approvals.decide`` → the shield's judges), so
approving a key, lowering SSH access, lifting a freeze, accepting a list's new size, unlocking remote access, switching
the automatic block off and unblocking an address wait for the person; the rest apply at once. The owner's freeze
(``freeze_machine``) is always the trusted level, which the person can lift themselves: a full freeze, which only the
organisation can lift, is never a client's. A refusal is Network Shield's own (``ShieldApiError``), its words kept.
"""

from __future__ import annotations

from typing import Any, Callable, Mapping, Optional

from . import models, readings
from ..kernel.json_values import count, json_list, json_map, json_rows, moment, moment_or, whole
from .changes import Outcome, judged_as, through_approvals

def _read(name: str) -> Mapping[str, Any]:
    from .. import shields
    return json_map(shields.front.network_read(name))


# -- the reads ------------------------------------------------------------------------------------------------------

def system() -> models.SystemStatus:
    return readings.system_record(_read("system"))


def exposure() -> models.ExposureView:
    return readings.exposure_record(_read("exposure"))


def posture() -> models.PostureView:
    return readings.posture_record(_read("posture"))


def traffic() -> models.NetworkTraffic:
    return readings.traffic_record(_read("connections"))


def freeze_record(view: Mapping[str, Any]) -> models.FreezeStatus:
    """A freeze as the shield's ``FreezeState`` gives it (only a frozen machine has a since, a reason, a level)."""
    frozen = bool(view.get("frozen"))
    return models.FreezeStatus(frozen=frozen, since=moment_or(view.get("since")) or None if frozen else None,
                               reason=str(view.get("reason") or "") if frozen else "",
                               level=str(view.get("level") or "") if frozen else "",
                               organisation=str(view.get("organisation") or "") if frozen else "",
                               in_effect=bool(view.get("in_effect")) if frozen else False,
                               auto_release_at=moment_or(view.get("auto_release_at")) or None if frozen else None,
                               agents_paused=bool(view.get("agents_paused")), network=str(view.get("network") or ""),
                               detail=str(view.get("detail") or ""))


def _approved(value: Any) -> Optional[bool]:
    return value if isinstance(value, bool) else None


def _keys_read(inventory: Mapping[str, Any]) -> tuple[bool, str]:
    """Whether *inventory* holds every key that can log in, and why not: only a list that says so itself does (LES-159)."""
    readable = isinstance(inventory.get("keys"), (list, tuple))
    complete = readable and inventory.get("complete") is True
    return complete, str(inventory.get("reason") or "") or ("" if complete else "the list of keys could not be read")


def ssh_record(view: Mapping[str, Any]) -> models.SshAccessStatus:
    """The SSH access view. *enabled*: the helper reports SSH control in effect now (LES-166: measured, never the saved
    setting); *sessions*: live sessions into this machine; *keys_waiting*: keys that can log in and are not approved."""
    control, inventory, org = json_map(view.get("control")), json_map(view.get("inventory")), view.get("organisation")
    keys = tuple(models.SshKey(user=str(key.get("user") or ""), fingerprint=str(key.get("fingerprint") or ""),
                               key_type=str(key.get("key_type") or ""), comment=str(key.get("comment") or ""),
                               approved=bool(key.get("approved")), cert_authority=bool(key.get("cert_authority")),
                               file=str(key.get("file") or ""))
                 for key in map(json_map, json_list(inventory.get("keys"))))
    keys_complete, keys_reason = _keys_read(inventory)
    logins = json_rows(lambda row: models.SshLogin(direction="out" if row.get("direction") == "out" else "in",
                                   remote_ip=str(row.get("remote_ip") or ""), user=str(row.get("user") or ""),
                                   program=str(row.get("program") or ""), method=str(row.get("method") or ""),
                                   approved=_approved(row.get("approved")), remote_port=whole(row.get("remote_port")),
                                   local_port=whole(row.get("local_port")), pid=whole(row.get("pid")),
                                   started=moment(row.get("started")), fingerprint=str(row.get("fingerprint") or "")), view.get("sessions"))
    approved = json_rows(lambda row: models.SshApproval(fingerprint=str(row.get("fingerprint") or ""),
                                        kind="authority" if row.get("kind") == "authority" else "key",
                                        users=tuple(str(user) for user in json_list(row.get("users"))),
                                        label=str(row.get("label") or ""),
                                        origin="organisation" if row.get("origin") == "organisation" else "local"), view.get("approved"))   # never the key's public text
    return models.SshAccessStatus(
        enabled=bool(control.get("fresh")), sessions=sum(1 for login in logins if login.direction == "in"),
        keys_waiting=sum(1 for key in keys if not key.approved),
        level=str(view.get("level") or ""), effective_level=str(view.get("effective_level") or ""),
        levels=tuple(str(level) for level in json_list(view.get("levels"))),
        organisation=models.SshOrganisation(name=str(json_map(org).get("name") or ""), level=json_map(org).get("level") or None,
                                            local_entries_allowed=bool(json_map(org).get("local_entries_allowed")))
        if isinstance(org, Mapping) else None,
        refused=str(view.get("refused") or ""),
        control=models.SshControl(supported=bool(control.get("supported")), error=str(control.get("error") or ""),
                                  in_effect=_approved(control.get("in_effect")), fresh=bool(control.get("fresh"))),
        keys_complete=keys_complete, keys_reason=keys_reason,
        keys_read_at=moment_or(inventory.get("read_at")) or None, keys=keys, approved=approved,
        own_approvals=tuple(str(entry.get("fingerprint") or "") for entry in map(json_map, json_list(view.get("local")))),
        unreadable=json_rows(lambda row: models.SshUnreadable(shown=str(row.get("shown") or ""), why=str(row.get("why") or ""),
                                              text=str(row.get("text") or "")), view.get("unreadable")),
        logins=logins,
        recent=json_rows(lambda row: models.SshNote(at=moment(row.get("ts")), text=str(row.get("text") or ""),
                                    kind=str(row.get("kind") or "")), view.get("events")),
        freeze=freeze_record(json_map(view.get("freeze"))) if isinstance(view.get("freeze"), Mapping) else None)


def ssh() -> models.SshAccessStatus:
    from .. import shields
    return ssh_record(json_map(shields.ssh_status()))


def freeze() -> models.FreezeStatus:
    from .. import shields
    return freeze_record(json_map(shields.freeze_status()))


def _lists(found: Any) -> tuple[models.PublicList, ...]:
    return json_rows(lambda row: models.PublicList(id=str(row.get("id") or ""), name=str(row.get("name") or ""),
                                   names=whole(row.get("names")), problem=str(row.get("problem") or ""),
                                   refused=str(row.get("refused") or ""), copy_date=str(row.get("copy_date") or "")), found)


def lists() -> tuple[models.PublicList, ...]:
    from .. import shields
    return _lists(shields.front.network_read("lists"))


def _brute_force(value: Any) -> models.BruteForce:
    found = json_map(value)
    return models.BruteForce(enabled=bool(found.get("enabled")), failures=count(found.get("failures")),
                             window_minutes=count(found.get("window_minutes")),
                             block_minutes=count(found.get("block_minutes")))


def _blocked(value: Any) -> tuple[models.BlockedAddress, ...]:
    return json_rows(lambda row: models.BlockedAddress(ip=str(row.get("ip") or ""), reason=str(row.get("reason") or ""),
                                       until=moment(row.get("until"))), value)


def _session(row: Mapping[str, Any]) -> models.RemoteSession:
    """A live session as the page shows it; its processes by name and executable path only (never arguments)."""
    who = json_map(row.get("who"))
    return models.RemoteSession(
        id=str(row.get("id") or ""), how=str(row.get("how") or ""), how_label=str(row.get("how_label") or ""),
        method=str(row.get("method") or ""), fingerprint=str(row.get("fingerprint") or ""), user=str(row.get("user") or ""),
        remote_ip=str(row.get("remote_ip") or ""), remote_port=whole(row.get("remote_port")),
        local_port=whole(row.get("local_port")), pid=whole(row.get("pid")), started=moment(row.get("started")),
        duration=whole(row.get("duration")),
        who=models.RemoteWho(ip=str(who.get("ip") or ""), tailscale_name=str(who.get("tailscale_name") or ""),
                             host=str(who.get("host") or "")) if who else None,
        processes=json_rows(lambda one: models.RemoteProcess(pid=whole(one.get("pid")), name=str(one.get("name") or ""),
                                             path=str(one.get("path") or "")), row.get("processes")))


def _tools(found: Any, kind: str) -> tuple[models.RemoteTool, ...]:
    return json_rows(lambda row: models.RemoteTool(id=str(row.get("id") or ""), name=str(row.get("name") or ""), kind=kind,
                                   pids=tuple(int(pid) for pid in json_list(row.get("pids")) if isinstance(pid, int)),
                                   active=bool(row.get("active")),
                                   ports=tuple(int(port) for port in json_list(row.get("ports")) if isinstance(port, int))), found)


#: A remote alert's severities (the records' own words); anything else reads as info.
_SEVERITIES = ("info", "low", "medium", "high", "critical")


def _remote_live(view: Mapping[str, Any]) -> dict[str, Any]:
    """The remote view's live parts: sessions, alerts, the failed-login timeline, services, apps and tunnels."""
    labels, services = json_map(view.get("service_labels")), json_map(view.get("services"))
    return {
        "sessions": json_rows(lambda row: _session(row), view.get("sessions")),
        "recent": json_rows(lambda row: models.RemoteAlert(kind=str(row.get("kind") or ""), at=moment(row.get("ts")),
                                           severity=row.get("severity") if row.get("severity") in _SEVERITIES else "info",
                                           text=str(row.get("text") or ""), remote_ip=str(row.get("remote_ip") or "")), view.get("recent")),
        "failed_timeline": tuple(int(count) for count in json_list(view.get("failed_timeline")) if isinstance(count, int)),
        "services": tuple(models.RemoteService(id=str(name), label=str(labels.get(name) or name), on=bool(on))
                          for name, on in services.items()),
        "apps": _tools(view.get("apps"), "app"), "tunnels": _tools(view.get("tunnels"), "tunnel")}


def remote() -> models.RemoteAccess:
    view = _read("remote-access")
    auto = json_map(view.get("auto_block"))
    return models.RemoteAccess(
        watching=bool(view.get("watching")), lock=bool(view.get("lock")), lock_active=bool(view.get("lock_active")),
        lock_error=str(view.get("lock_error") or ""),
        brute_force=_brute_force(view.get("brute_force")),
        auto_block=models.AutoBlock(in_force=bool(auto.get("in_force")), because=str(auto.get("because") or "")),
        listed_kinds=tuple(str(kind) for kind in json_list(view.get("listed_kinds"))),
        endable_kinds=tuple(str(kind) for kind in json_list(view.get("endable_kinds"))),
        blocked=_blocked(view.get("blocked")),
        failed_logins=json_rows(lambda row: models.FailedLogin(ip=str(row.get("ip") or ""), count=whole(row.get("count")),
                                               users=tuple(str(user) for user in json_list(row.get("users"))),
                                               last=moment(row.get("last"))), view.get("failed_logins")),
        **_remote_live(view))


def _optional_bool(value: Any) -> Optional[bool]:
    return value if isinstance(value, bool) else None


def _enforcer(found: Mapping[str, Any]) -> models.EnforcerStatus:
    """The helper as it last reported; its authentication and last error stay the page's own (not shown here)."""
    flags = ("installed", "running", "dns_active", "firewall_active", "cut_active", "ssh_lockdown_active",
             "remote_lock_active")
    return models.EnforcerStatus(
        **{flag: bool(found.get(flag)) for flag in flags},
        errors={str(name): str(words) for name, words in json_map(found.get("errors")).items()},
        pf_enabled=_optional_bool(found.get("pf_enabled")), resolver_ok=_optional_bool(found.get("resolver_ok")),
        cut_total=count(found.get("cut_total")), reported_at=moment_or(found.get("reported_at"), None) or None,
        queries=count(found.get("queries")), firewall_dropped=count(found.get("firewall_dropped")),
        blocked_total=count(found.get("blocked_total")))


def _blocked_names(rows: Any, when: str) -> tuple[models.BlockedName, ...]:
    """Refused names; *when* is the row's time field (the busiest: ``last``, the recent: ``ts``)."""
    return json_rows(lambda row: models.BlockedName(domain=str(row.get("domain") or ""), list=str(row.get("list") or ""),
                                    count=whole(row.get("count")), at=moment(row.get(when))), rows)


def overview() -> models.NetworkOverview:
    view = _read("overview")
    graph = json_map(view.get("graph"))
    return models.NetworkOverview(
        protections=tuple(str(each) for each in json_list(view.get("protections"))), blocking=bool(view.get("blocking")),
        helper=bool(view.get("helper")), addons=bool(view.get("addons")), enforcer=_enforcer(json_map(view.get("enforcer"))),
        graph=models.GraphState(**{flag: bool(graph.get(flag)) for flag in
                                   ("ready", "loading", "keeping_last_lists", "syncing", "complete")},
                                reachable=_optional_bool(graph.get("reachable")), domains=count(graph.get("domains")),
                                ips=count(graph.get("ips"))),
        top_blocked=_blocked_names(view.get("top_blocked"), "last"),
        alerts=json_rows(lambda row: models.NetworkAlert(kind=str(row.get("kind") or ""), at=moment(row.get("ts")),
                                         severity=row.get("severity") if row.get("severity") in _SEVERITIES else "info",
                                         text=str(row.get("text") or ""), title=str(row.get("title") or "")), view.get("alerts")))


def address(ip: str) -> models.AddressInfo:
    """What this machine knows of *ip* (an IP address the caller checked): the name DNS Shield saw it looked up as, and
    when (Network Shield's ``address`` read; never an outside lookup)."""
    from .. import shields
    found = json_map(shields.front.network_read("address", {"ip": ip}))
    return models.AddressInfo(ip=str(found.get("ip") or ip), domain=str(found.get("domain") or ""),
                              seen_at=moment_or(found.get("seen_at")) or None, source=str(found.get("source") or ""),
                              country=str(found.get("country") or "unknown"), network=str(found.get("network") or "unknown"))


def recent_blocks(limit: int = 100, offset: int = 0) -> tuple[tuple[models.BlockedName, ...], bool]:
    """The latest refused names, newest first: at most *limit* of them after the first *offset*, and whether more
    remain after those (the shield keeps its latest 300). WHY one more is asked: a page that says nothing of the rest
    reads as the whole list (the SDK's page gaps, 2026-12-25)."""
    from .. import shields
    limit, offset = max(0, limit), max(0, offset)
    asked = {"limit": str(offset + limit + 1)}
    found = _blocked_names(json_map(shields.front.network_read("blocks", asked)).get("recent"), "ts")
    return found[offset:offset + limit], len(found) > offset + limit   # the shield slices too; this holds to the page


def _remote_lock(answer: Any) -> models.RemoteLock:
    found = json_map(answer)
    return models.RemoteLock(lock=bool(found.get("lock")), brute_force=_brute_force(found.get("brute_force")),
                             blocked=_blocked(found.get("blocked")))


# -- the writes (each through the approval gate) ----------------------------------------------------------------------

def _write(operation: str, body: dict, read: Callable[[Any], Any], *, peer: Any = None) -> Outcome:
    """Apply v1 *operation* with *body* once the approval gate lets it: the Network Shield write its row is judged as
    (an approval never binds a field the shield keeps out of it, such as a release code: ``approvals.decide``)."""
    from .. import approvals
    route = judged_as(operation)
    _shield, name = approvals.shield_write(route) or ("", "")

    def apply() -> Any:
        from .. import shields
        return read(shields.front.network_write(name, body, peer=peer))
    return through_approvals(route, body, apply)


def ssh_settings(change: models.SshSettingsChange, *, peer: Any = None) -> Outcome:
    """Set the SSH access level. *peer* is the connection the change was asked on (``shields.Peer``): the shield refuses a
    raise that would end the asker's own SSH session, and without it can not tell that session from an intruder's."""
    body: dict = {}
    if change.level is not None:
        body["level"] = change.level
    if change.remove_unreadable:
        body["remove_unreadable"] = list(change.remove_unreadable)
    return _write("shields.network.ssh_settings", body, lambda view: ssh_record(json_map(view)), peer=peer)


def approve_key(change: models.SshKeyApproval) -> Outcome:
    body = {"fingerprint": change.fingerprint, "users": list(change.users), **({"label": change.label} if change.label else {})}
    return _write("shields.network.approve_key", body, lambda view: ssh_record(json_map(view)))


def unapprove_key(change: models.SshKeyChoice) -> Outcome:
    return _write("shields.network.unapprove_key", {"fingerprint": change.fingerprint}, lambda view: ssh_record(json_map(view)))


def remove_key(change: models.SshKeyRemoval) -> Outcome:
    return _write("shields.network.remove_key", {"user": change.user, "fingerprint": change.fingerprint},
                  lambda answer: models.SshKeyRemovalRequested(requested=bool(json_map(answer).get("requested"))))


#: The one freeze level a client asks for. WHY: a full freeze cuts this machine off until the organisation's release
#: code or key lifts it; a client that started one could lock the person out of their own machine.
CLIENT_FREEZE_LEVEL = "trusted"


def freeze_machine(change: models.Freeze) -> Outcome:
    """Freeze this machine now at the trusted level (tightening: it applies at once, never held)."""
    body = {"level": CLIENT_FREEZE_LEVEL, "reason": change.reason, "auto_release_seconds": change.auto_release_seconds}
    return _write("shields.network.freeze_machine", body, lambda state: freeze_record(json_map(state)))


def unfreeze(change: models.Unfreeze) -> Outcome:
    """Lift the freeze: the person's own yes (``local``), the organisation's release code (``code``) or its signed
    release (``organisation``: the signature and what it is bound to). Lifting a freeze in force waits for the person;
    the approval binds the way it is lifted and never keeps the release code (the shield checks the code on apply)."""
    if change.by not in ("local", "code", "organisation"):
        raise ValueError("by is local, code or organisation")
    body: dict = {"by": change.by}
    if change.by == "code":
        body["release_code"] = change.release_code
    elif change.by == "organisation":
        body.update(signature_hex=change.signature_hex, command_id=change.command_id, expires_at=change.expires_at,
                    machine_id=change.machine_id)
    return _write("shields.network.unfreeze", body, lambda state: freeze_record(json_map(state)))


def accept_list_size(change: models.ListSizeAcceptance) -> Outcome:
    return _write("shields.network.accept_list_size", {"list": change.list}, _lists)


def remote_settings(change: models.RemoteSettingsChange) -> Outcome:
    body: dict = {}
    if change.lock is not None:
        body["lock"] = change.lock
    rules = {key: value for key, value in (("enabled", change.brute_force_enabled), ("failures", change.brute_force_failures),
                                           ("window_minutes", change.brute_force_window_minutes),
                                           ("block_minutes", change.brute_force_block_minutes)) if value is not None}
    if rules:
        body["brute_force"] = rules   # the shield's own body: it merges, checks each range and judges looser rules
    return _write("shields.network.remote_settings", body, _remote_lock)


def end_session(change: models.SessionEnd) -> Outcome:
    """Ask the system protection helper to end a live remote session (it only protects more: applies at once; a
    session that already ended is the shield's own 404, and a kind the helper cannot end here its 409)."""
    return _write("shields.network.end_session", {"session_id": change.session_id},
                  lambda answer: models.SessionEndRequested(requested=bool(json_map(answer).get("requested")),
                                                            session_id=str(json_map(answer).get("session_id") or "")))


def block_address(change: models.AddressBlock) -> Outcome:
    """Refuse an address inbound for some minutes (it only protects more: applies at once)."""
    return _write("shields.network.block_address", {"ip": change.ip, "minutes": change.minutes}, _remote_lock)


def posture_fix(change: models.PostureFix) -> Outcome:
    """Ask for a one-click fix or its undo (undoing a fix the person wanted waits for the person: the shield's judge)."""
    return _write("shields.network.posture_fix", {"fix": change.fix, "apply": change.apply},
                  lambda answer: models.PostureFixes(wanted=tuple(str(each) for each in json_list(json_map(answer).get("wanted")))))


def posture_refresh() -> Outcome:
    """Ask the system protection helper for a fresh posture look (at once)."""
    return _write("shields.network.posture_refresh", {},
                  lambda answer: models.PostureRefreshRequested(refresh=count(json_map(answer).get("refresh"))))


def tamper_guard(change: models.TamperGuardChange) -> Outcome:
    """Switch the tamper guard on (at once) or off (while it is on, that waits for the person: the shield's judge)."""
    return _write("shields.network.tamper_guard", {"on": change.on}, lambda answer: models.TamperGuardState(on=bool(json_map(answer).get("on"))))


def unblock(change: models.AddressUnblock) -> Outcome:
    return _write("shields.network.unblock", {"ip": change.ip}, _remote_lock)


__all__ = ["CLIENT_FREEZE_LEVEL", "accept_list_size", "approve_key", "block_address", "end_session",
           "exposure", "freeze", "freeze_machine", "freeze_record", "lists", "overview", "posture", "posture_fix",
           "posture_refresh", "recent_blocks", "remote", "remote_settings", "remove_key", "ssh", "ssh_record",
           "ssh_settings", "system", "tamper_guard", "traffic", "unapprove_key", "unblock", "unfreeze"]
