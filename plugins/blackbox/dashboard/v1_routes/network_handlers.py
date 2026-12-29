"""The v1 operations of the Network Shield page (engine SDK A4, design §20; DEC-298): parse the body as its public
record, call the engine's Network Shield entries (``engine.network``), and answer the record, a page, a held change
(428) or the error.

Usage::

    NETWORK_HANDLERS["shields.network.traffic"](call)   # -> a JSON response

Every one is the owner's (the route table's scopes; the router refuses an agent before a handler runs). A refusal is
Network Shield's own, its words kept (``change_handlers``' guard): the shield is off (409), a fingerprint that is not
one, a release code that does not lift the freeze (403). The owner's freeze is always the trusted level
(``engine.network.freeze_machine``).
"""

from __future__ import annotations

import ipaddress
from typing import Any, Callable

from ... import engine
from ...kernel import query_values
from ..shields_routes import api_routes
from . import answers
from .change_handlers import guarded, outcome, record
from .handlers import Call, viewed


def _unfreeze(call: Call) -> Any:
    try:
        return outcome(call, call.front.network.unfreeze(record(call, engine.models.Unfreeze)))
    except ValueError as bad:
        return answers.error(call.request, 400, "invalid_request", str(bad))


def _ssh_settings(call: Call) -> Any:
    # WHY the connection: raising the level must not end the asker's own SSH session, and only the socket says which it is
    change = record(call, engine.models.SshSettingsChange)
    return outcome(call, call.front.network.ssh_settings(change, peer=api_routes.peer_of(call.request)))


def _blocks(call: Call) -> Any:
    limit = query_values.whole_value(call.query.get("limit"), "limit")   # BadQueryValue: a 400 naming it
    limit = 100 if limit is None else limit
    if not 1 <= limit <= MAX_BLOCKS:   # a page of none, or one past what is kept, is refused, never cut silently
        return answers.error(call.request, 400, "invalid_request", f"limit is 1 to {MAX_BLOCKS}", param="limit")
    offset = query_values.page_offset(call.query.get("cursor"))
    items, more = call.front.network.recent_blocks(limit, offset)
    return answers.page(items, str(offset + limit) if more and offset + limit < MAX_BLOCKS else None)


def _address(call: Call) -> Any:
    try:   # WHY checked here: the answer names the address it was asked, as the engine reads it (never a raw spelling)
        ip = str(ipaddress.ip_address((call.query.get("ip") or "")[:MAX_ADDRESS_CHARS]))
    except ValueError:
        return answers.error(call.request, 400, "invalid_request", "ip is an IP address", param="ip")
    return answers.ok(call.front.network.address(ip))


#: The longest text an address query is read as (an IPv6 address with a zone is under 64 characters).
MAX_ADDRESS_CHARS = 64
#: The most refused names one blocks read answers (the shield keeps at most this many: enforcement.MAX_RECENT).
MAX_BLOCKS = 300


def _change(entry: str, model: str, *, many: bool = False) -> Callable[[Call], Any]:
    """The handler of one write: the body read as *model*, passed to ``engine.network.<entry>``."""
    def work(call: Call) -> Any:
        return outcome(call, getattr(call.front.network, entry)(record(call, getattr(engine.models, model))), many=many)
    return work


NETWORK_HANDLERS: dict[str, Callable[[Call], Any]] = {name: guarded(work) for name, work in {
    "shields.network.system": lambda call: answers.ok(call.front.network.system()),
    "shields.network.traffic": lambda call: answers.ok(call.front.network.traffic()),
    "shields.network.lists": lambda call: answers.page(viewed(call, call.front.network.lists(), engine.viewer.public_list),
                                                       None),
    "shields.network.remote": lambda call: answers.ok(call.front.network.remote()),
    "shields.network.overview": lambda call: answers.ok(call.front.network.overview()),
    "shields.network.exposure": lambda call: answers.ok(call.front.network.exposure()),
    "shields.network.posture": lambda call: answers.ok(call.front.network.posture()),
    "shields.network.posture_fix": _change("posture_fix", "PostureFix"),
    "shields.network.posture_refresh": lambda call: outcome(call, call.front.network.posture_refresh()),
    "shields.network.tamper_guard": _change("tamper_guard", "TamperGuardChange"),
    "shields.network.blocks": _blocks,
    "shields.network.address": _address,
    "shields.network.ssh_settings": _ssh_settings,
    "shields.network.approve_key": _change("approve_key", "SshKeyApproval"),
    "shields.network.unapprove_key": _change("unapprove_key", "SshKeyChoice"),
    "shields.network.remove_key": _change("remove_key", "SshKeyRemoval"),
    "shields.network.freeze_machine": _change("freeze_machine", "Freeze"),
    "shields.network.unfreeze": _unfreeze,
    "shields.network.accept_list_size": _change("accept_list_size", "ListSizeAcceptance", many=True),
    "shields.network.remote_settings": _change("remote_settings", "RemoteSettingsChange"),
    "shields.network.unblock": _change("unblock", "AddressUnblock"),
    "shields.network.end_session": _change("end_session", "SessionEnd"),
    "shields.network.block_address": _change("block_address", "AddressBlock"),
}.items()}

__all__ = ["NETWORK_HANDLERS"]
