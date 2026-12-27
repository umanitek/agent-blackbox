"""Lock remote access, block who keeps guessing, and end a session — Network Shield's remote-access
protections (PROTECT). Each becomes part of the plan the root helper applies (``remote``).

* **Lock remote access** (one switch): the remote-access ports — SSH, Screen Sharing, Remote
  Management, file sharing, Remote Apple Events — refuse every new connection but this machine's.
  Sessions already open stay open, and SSH lockdown's allowed sources keep SSH. Tailscale's own SSH
  server is not covered. Remote-control apps connect OUT to their vendor's relay, which the firewall
  cannot tell apart by app: while locked, their relay domains (:func:`catalog.relay_domains`)
  are refused by DNS Shield — so that part needs DNS Shield on, and an app that connects by
  address still gets through. Per-app blocking comes with the signed Network Extension.
* **Brute-force auto-block** (opt-in, off by default; always on while SSH access is strict or
  maximum): an address with N failed logins within M minutes is refused inbound for a cooling
  period. Failed logins never freeze the machine (scanners would freeze every one).
* **Blocked addresses**: blocked by the user (or by auto-block), each with an expiry.
* **End session**: a session the user confirmed ending, handed to the helper once, with the pid
  and start the watch reported (the helper checks it is still exactly that session). Refused where
  the helper ends none (Linux, BB-237): there blocking the address stops the session.

Settings and blocks are kept apart (``network-shield/remote-lock.json``); the public shield's
settings schema is not touched. Defaults: everything off.

**Undo:** switching the lock off drops its pf rules and the relay domains at the helper's next
plan (seconds); unblocking an address — or its expiry — removes it from the pf table; switching
auto-block off stops new blocks (existing ones still expire, or can be unblocked); an end request
is one-shot and changes nothing that persists. With Network Shield off the plan's remote part is
all-off unless SSH access is strict or maximum (:func:`in_force`).
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time
from typing import Any, Mapping, Optional

from ....kernel import constants
from ....kernel.bounded_files import read_json_object, write_json_object
from ....shields.network import mode as mode_module
from ....shields.shield_api import ShieldApiError
from ..monitor import gateways, platform, remote_access

DEFAULT_BRUTE_FORCE = {"enabled": False, "failures": 5, "window_minutes": 10, "block_minutes": 60}
LIMITS = {"failures": (3, 50), "window_minutes": (1, 120), "block_minutes": (5, 10080)}
MAX_BLOCKED = 1000
DEFAULT_BLOCK_MINUTES = 24 * 60
#: An end request the helper has not acted on within this is dropped (the session changed).
END_EXPIRES_SECONDS = 120
#: Failures that already counted stop counting: ``forgiven`` {ip: when} (an unblock, or an automatic block) is kept
#: this long (the longest window failures are counted over), then dropped. At most :data:`MAX_BLOCKED`, the newest: a
#: flood of addresses never grows the file past what is read back; one dropped early can only be blocked again.
FORGIVEN_SECONDS = LIMITS["window_minutes"][1] * 60
#: Kinds of session the helper can end on this system: those with a process of their own; none on Linux yet.
ENDABLE = platform.ENDABLE_SESSIONS

_lock = threading.Lock()
#: Gateways and organisation servers already reported as not auto-blocked (one alert each per run, not per report).
_noted_gateways: set[str] = set()


def _path() -> Any:
    return constants.blackbox_home() / "network-shield" / "remote-lock.json"


def _read() -> dict[str, Any]:
    state = read_json_object(_path()) or {}
    return {"lock": bool(state.get("lock", False)), "brute_force": {**DEFAULT_BRUTE_FORCE, **(state.get("brute_force") or {})},
            "blocked": list(state.get("blocked", [])), "end": list(state.get("end", [])),
            "forgiven": dict(state.get("forgiven") or {})}


def _write(state: dict[str, Any]) -> None:
    write_json_object(_path(), state, what="Network Shield's remote-access protections")


def _prune(state: dict[str, Any], now: float) -> dict[str, Any]:
    state["blocked"] = [b for b in state["blocked"] if float(b.get("until") or 0) > now][-MAX_BLOCKED:]
    state["end"] = [e for e in state["end"] if now - float(e.get("at") or 0) < END_EXPIRES_SECONDS]
    recent = [(ip, at) for ip, at in state["forgiven"].items() if now - float(at or 0) < FORGIVEN_SECONDS]
    state["forgiven"] = dict(sorted(recent, key=lambda item: float(item[1]))[-MAX_BLOCKED:])
    return state


def settings(now: Optional[float] = None) -> dict[str, Any]:
    """The lock, the auto-block settings and the blocked addresses (expired ones left out)."""
    now = time.time() if now is None else now
    state = _prune(_read(), now)
    return {"lock": state["lock"], "brute_force": state["brute_force"], "blocked": state["blocked"]}


def update(body: Mapping[str, Any]) -> dict[str, Any]:
    """Saves ``{"lock": bool, "brute_force": {"enabled", "failures", "window_minutes", "block_minutes"}}``
    (either part optional); anything invalid is refused with a sentence and nothing is stored."""
    with _lock:
        state = _read()
        if "lock" in body:
            if not isinstance(body["lock"], bool):
                raise ShieldApiError(400, "lock must be true or false")
            state["lock"] = body["lock"]
        if "brute_force" in body:
            raw = body["brute_force"]
            if not isinstance(raw, dict):
                raise ShieldApiError(400, "brute_force must be an object")
            merged = dict(state["brute_force"])
            if "enabled" in raw:
                if not isinstance(raw["enabled"], bool):
                    raise ShieldApiError(400, "brute_force.enabled must be true or false")
                merged["enabled"] = raw["enabled"]
            for key, (low, high) in LIMITS.items():
                if key in raw:
                    if type(raw[key]) is not int or not low <= raw[key] <= high:
                        raise ShieldApiError(400, f"brute_force.{key} must be a whole number from {low} to {high}")
                    merged[key] = raw[key]
            state["brute_force"] = merged
        _write(state)
    return settings()


def _address(value: Any) -> str:
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        raise ShieldApiError(400, "that is not an IP address") from None
    if address.is_loopback or address.is_unspecified:
        raise ShieldApiError(400, "this machine's own address cannot be blocked")
    return str(address)


def block(value: Any, minutes: int = DEFAULT_BLOCK_MINUTES, reason: str = "blocked by you", now: Optional[float] = None,
          *, automatic: bool = False) -> dict[str, Any]:
    """Refuses *value* inbound for *minutes* (5 minutes to 7 days), or longer when it is already blocked for longer:
    blocking again never shortens a block (only :func:`unblock`, the person's own control, ends one early). Never an
    address inside the organisation's server
    (LES-212: what a freeze keeps reachable, and what can release it), the one rule the automatic block reads too
    (:func:`check_failures`): blocking it by hand would cut the machine off from its organisation the same way."""
    now = time.time() if now is None else now
    if type(minutes) is not int or not 5 <= minutes <= 10080:
        raise ShieldApiError(400, "minutes must be a whole number from 5 to 10080")
    address = _address(value)
    if _within(address, _organisation_server(now)):
        raise ShieldApiError(409, "This address is your organisation's server, which Blackbox keeps reachable (a "
                                  "freeze keeps it open, and it is what can lift one): it can not be blocked.")
    with _lock:
        state = _prune(_read(), now)
        wanted = {"ip": address, "until": now + minutes * 60, "reason": reason[:64], "at": now}
        # WHY the later one wins: a block is a protection, and replacing a 7-day automatic block with a 5-minute one by
        # re-blocking was a weakening that no hold judged (review, security 7). The reason stays with the kept expiry.
        current = next((b for b in state["blocked"] if b["ip"] == address), None)
        if current is None or float(current.get("until") or 0) < wanted["until"]:
            state["blocked"] = [b for b in state["blocked"] if b["ip"] != address] + [wanted]
            if automatic:   # its failures are spent: a block shorter than their window came back by itself (BB-232)
                state["forgiven"][address] = now
            _write(state)
    return settings(now)


def unblock(value: Any, now: Optional[float] = None) -> dict[str, Any]:
    """Lets *value* in again, and forgives its failed logins so far: only failures AFTER the
    unblock count toward blocking it again (E2E B6: its old failures re-blocked it at once)."""
    now = time.time() if now is None else now
    address = _address(value)
    with _lock:
        state = _prune(_read(), now)
        state["blocked"] = [b for b in state["blocked"] if b["ip"] != address]
        state["forgiven"][address] = now
        _write(state)
    return settings(now)


def _ssh_access_controlled() -> bool:
    """True while SSH access is strict or maximum: brute-force auto-block is then on whatever its
    own switch says (with the switch's numbers)."""
    from ..ssh_access import controlled   # lazy: ssh_access reads the monitor this module also reads
    return controlled()


#: Why brute-force auto-block is in force: its own switch, or SSH access at strict or maximum ("" = off).
BY_SWITCH, BY_SSH_ACCESS = "switch", "ssh-access"


def auto_block_because(rules: Mapping[str, Any]) -> str:
    """Why brute-force auto-block acts under *rules* (the stored ``brute_force``): :data:`BY_SWITCH`,
    :data:`BY_SSH_ACCESS`, or "" when it is off. The ONE definition :func:`check_failures` acts on
    and the remote-access read reports, so the page never says off while addresses are being
    blocked (BB-026, LES-225)."""
    if rules["enabled"]:
        return BY_SWITCH
    return BY_SSH_ACCESS if _ssh_access_controlled() else ""


def auto_block(now: Optional[float] = None) -> dict[str, Any]:
    """``{"in_force": bool, "because": "switch" | "ssh-access" | ""}`` for the remote-access read."""
    because = auto_block_because(settings(now)["brute_force"])
    return {"in_force": bool(because), "because": because}


def in_force(mode: Any) -> bool:
    """Whether the remote part (Lock remote access, blocked addresses, ending a session) is in force
    under *mode*: while Network Shield is on, or while SSH access is strict or maximum — its
    brute-force blocks apply with the shield off too.

    The ONE definition the helper's plan (:func:`plan_part`) and the remote-access page both read.
    WHY one: the page once asked only "is the shield on", so a block SSH access applied with the
    shield off could be neither seen nor lifted until it expired (BB-018)."""
    return bool(mode.enabled) or _ssh_access_controlled()


def _organisation_server(now: float) -> list[Any]:
    """The organisation's server (addresses and networks) that auto-block must never refuse."""
    from ..ssh_access import organisation_reachable   # lazy: ssh_access reads the monitor this module also reads
    return [ipaddress.ip_network(item, strict=False) for item in organisation_reachable(now)]


#: NAT64's well-known prefix: a gateway turns 64:ff9b::a.b.c.d into a.b.c.d (RFC 6052), so it is judged as a.b.c.d.
NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
#: The deprecated IPv4-compatible form ::a.b.c.d (RFC 4291 2.5.5.1); :: and ::1 are not IPv4 addresses.
_V4_COMPATIBLE = ipaddress.ip_network("::/96")


def carried_v4(ip: Any) -> Optional[ipaddress.IPv4Address]:
    """The IPv4 address an IPv6 address carries: IPv4-mapped (``::ffff:a.b.c.d``, any spelling), the old
    IPv4-compatible ``::a.b.c.d``, or NAT64's ``64:ff9b::a.b.c.d``; None for any other address. The helper judges
    the same way (``helper/src/egress/mod.rs`` ``embedded_v4``)."""
    if not isinstance(ip, ipaddress.IPv6Address):
        return None
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip in NAT64_PREFIX or (ip in _V4_COMPATIBLE and int(ip) > 1):
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def _within(address: str, networks: list[Any]) -> bool:
    """Whether *address*, or the IPv4 address it carries (:func:`carried_v4`), is inside any of *networks*. WHY the
    carried one too: on a NAT64 or dual-stack network the organisation's server reaches this machine as
    64:ff9b::<its address> or ::ffff:<its address>, and a block of that spelling cuts it off all the same (LES-212)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    candidates = [ip, *filter(None, [carried_v4(ip)])]
    return any(each in network for each in candidates for network in networks if each.version == network.version)


def check_failures(now: Optional[float] = None) -> list[str]:
    """Brute-force auto-block: addresses with too many failed logins inside the window (never one
    the user always allows, a gateway, or the organisation's own server) are blocked for the cooling
    period. Answers the newly blocked.

    WHY the organisation's server is never blocked: it is what an organisation reaches the machine
    from (its line, its investigators' read-only inspections) and the one thing a freeze keeps
    reachable. Blocking it after a few failed logins cut the machine off from its organisation while
    frozen, leaving only the offline release code (found in a live bench round, 2026-12-10)."""
    now = time.time() if now is None else now
    state = _read()
    rules, forgiven = state["brute_force"], state["forgiven"]
    if not auto_block_because(rules):
        return []
    allowed = set(mode_module.option(mode_module.current(), mode_module.OPT_ALLOW))
    # Behind NAT every attempt comes from the gateway: blocking it would refuse everyone (E2E S4).
    routers = gateways.addresses()
    counts: dict[str, int] = {}
    for failure in remote_access.failures_since(now - rules["window_minutes"] * 60):
        address = str(failure["ip"])
        if float(failure["ts"]) > float(forgiven.get(address) or 0):
            counts[address] = counts.get(address, 0) + 1
    already = {b["ip"] for b in settings(now)["blocked"]}
    server = _organisation_server(now) if counts else []
    newly = []
    for address, count in counts.items():
        if count >= rules["failures"] and _within(address, server):
            if address not in _noted_gateways:
                _noted_gateways.add(address)
                remote_access.note({"kind": "remote-organisation-not-blocked", "ts": now, "remote_ip": address,
                                    "how": "ssh", "method": "", "user": ""})
            continue
        if count >= rules["failures"] and address in routers:
            if address not in _noted_gateways:
                _noted_gateways.add(address)
                remote_access.note({"kind": "remote-gateway-not-blocked", "ts": now, "remote_ip": address, "how": "ssh",
                                    "method": "", "user": ""})
            continue
        if count >= rules["failures"] and address not in already and address not in allowed:
            try:
                block(address, rules["block_minutes"], f"{count} failed logins", now, automatic=True)
            except ShieldApiError:
                continue
            remote_access.note({"kind": "remote-auto-blocked", "ts": now, "remote_ip": address, "how": "ssh", "method": "", "user": ""})
            newly.append(address)
    return newly


def request_end(session: Mapping[str, Any], now: Optional[float] = None) -> None:
    """Queues ending *session* (a live one from the watch) for the helper's next plan."""
    now = time.time() if now is None else now
    if not ENDABLE:
        raise ShieldApiError(409, "Blackbox cannot end a session on this system yet. Block its address instead: nothing more from it gets in.")
    if session.get("how") not in ENDABLE:
        raise ShieldApiError(409, "This kind of session has no process of its own to end.")
    # The helper never ends pid 0/1 (launchd); queuing it would answer "requested" for an end
    # that cannot happen (E2E B5). Said now, in the window, instead.
    if not isinstance(session.get("pid"), int) or session["pid"] <= 1:
        raise ShieldApiError(409, "Blackbox cannot tell which process serves this session, so it cannot end it.")
    with _lock:
        state = _prune(_read(), now)
        state["end"] = [e for e in state["end"] if e["session_id"] != session["id"]]
        state["end"].append({"session_id": session["id"], "pid": int(session["pid"]), "started": int(session["started"]), "at": now})
        _write(state)


def plan_part(enabled: bool, now: Optional[float] = None) -> dict[str, Any]:
    """The plan's ``remote`` part: all off while the shield is off."""
    now = time.time() if now is None else now
    if not enabled:
        return {"lock": False, "block": [], "end": []}
    state = _prune(_read(), now)
    return {"lock": state["lock"], "block": sorted(b["ip"] for b in state["blocked"]),
            "end": [{"session_id": e["session_id"], "pid": e["pid"], "started": e["started"]} for e in state["end"]]}


def relay_domains(enabled: bool) -> list[str]:
    """Remote-control apps' relay domains while the lock is on (for DNS Shield to refuse)."""
    return remote_access.catalog.relay_domains() if enabled and _read()["lock"] else []


def version(enabled: bool, now: Optional[float] = None) -> str:
    """What the remote part of the plan is now (a cache key: a change rebuilds the plan)."""
    return json.dumps([plan_part(enabled, now), relay_domains(enabled)], sort_keys=True)
