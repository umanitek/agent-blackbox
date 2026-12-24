"""Which changes turn protection DOWN — those wait for the person's approval.

A change is judged by what it ASKS (its route and body) against what is on now. Anything that
makes Blackbox see or stop less is weakening — and so are two privacy choices, starting to keep
the text of prompts (``agent_activity.record_prompt_text``) and turning community sharing on (judged by
``community.consent.sharing_weakening``, a section judge): they too wait for the person; anything else (turning a protection on, a stricter
mode, a new protected path, a change of an unrelated option) applies at once. When the current
value cannot be read, a change that COULD weaken is treated as weakening (fails toward asking).

Each gated route has one judge in :data:`JUDGES` — ``judge(body, current) -> [reasons]``, each
reason a short sentence for the dialog. *current* is :class:`Current`, read lazily. A shield's own
writes (``/api/shields/<id>/api/<name>``) are judged by that shield (``ShieldApi.weakening``:
it knows its own state), so the core names no shield here.

Lists have a DIRECTION: on a shield's allow-lists (``Shield.allow_lists`` — who may SSH in, hosts
an agent may reach, names never blocked) ADDING an entry turns protection down; on every other
list (block lists, protected paths, chosen protections, wallets) REMOVING one does.

A change is checked ONCE: :func:`judge` answers whether the route's writer would refuse it
(``problems``), why it weakens protection (``reasons``) and the whole change it is (``meaning``). The
gate answers a change with problems itself; a change the person approved is applied only with the
meaning it had when they were asked.

Usage::

    judge("/api/settings", {"mode": "audit"}, Current.read())     # Verdict(problems=(), reasons=("Switch Blackbox …",))
    reasons("/api/settings", {"mode": "audit"}, Current.read())   # ["Switch Blackbox from Block to Audit mode …"]
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional

from ..kernel.agent_hosts import product_name
from ..kernel.display_safety import Worded, counted, named
from . import silencing
from ..kernel.settings import CATEGORY_LABELS
from .held import PrivacyReason, meaning_of
from .judged_routes import (ACCEPT_LISTING_ROUTE, AGENTS_ROUTE, CUSTOM_FORGET_ROUTE, HOOKS_ROUTE, SETTINGS_ROUTE, STOP_ROUTE,
                            shield_write)

#: Stronger modes rank higher.
MODE_RANK = {"audit": 0, "block": 1}
SEVERITY_RANK = {name: rank for rank, name in enumerate(("info", "low", "medium", "high", "critical"))}
#: Settings switches that, turned off, make Blackbox see less.
PROTECTING_SWITCHES = {"auto_attach": "protecting new agents automatically", "discover": "discovering new threats",
                       "osv_lookup": "checking packages against the vulnerability database"}


#: Settings sections another package owns: ``{key: judge(proposed) -> [reasons]}`` (its own state
#: is read by the judge). ``notify`` registers ``notifications`` through the dashboard.
SECTION_JUDGES: dict[str, Callable[[Any], list[str]]] = {}


@dataclass(frozen=True)
class Current:
    """What is on now: the settings view (``read_settings``) and each shield's mode
    (``{shield id: {"enabled": bool, <option>: [values]}}``). Empty = could not be read."""

    settings: Mapping[str, Any] = field(default_factory=dict)
    shields: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    #: ``{shield id: allow-list option names}`` (adding to these weakens).
    allow_lists: Mapping[str, frozenset[str]] = field(default_factory=dict)

    @staticmethod
    def read() -> Current:
        from .. import shields
        from ..kernel import settings
        try:
            view = settings.read_settings()
        except Exception:   # health: allow BLE001 -- unknown current value: a possibly weakening change asks
            view = {}
        try:
            # WHY drop an unreadable one: it reads as off with no lists, so judged against it a removal was
            # invisible (security review AJ1); left out, its state is unknown and every protecting-list change asks.
            modes = {shield_id: entry.get("mode") or {} for shield_id, entry in shields.settings_view().items()
                     if not (entry.get("mode") or {}).get("unreadable")}
        except Exception:   # health: allow BLE001 -- as above
            modes = {}
        try:
            allow = shields.allow_lists()
        except Exception:   # health: allow BLE001 -- unknown direction: every list change is judged both ways
            allow = {}
        return Current(view, modes, allow)


@dataclass(frozen=True)
class Verdict:
    """What :func:`judge` found: *problems* — why the change is invalid (it must not be applied, and
    there is nothing to confirm); *reasons* — why a valid change turns protection down (empty: it
    does not, apply it); *meaning* — the digest of the WHOLE change (``store.meaning_of``), which an
    approval is bound to, however the reasons are worded."""

    problems: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    meaning: str = ""


def _settings(body: Mapping[str, Any], current: Current) -> list[str]:
    """Every weakening in *body*, the most serious first (the person is always shown all of them)."""
    now = current.settings
    out: list[str] = []
    mode = body.get("mode")
    if isinstance(mode, str) and MODE_RANK.get(mode.lower(), -1) < MODE_RANK.get(str(now.get("mode", "block")).lower(), 1):
        out.append(f"Switch Blackbox to {mode.capitalize()} mode (threats are recorded, no longer stopped)")
    out.extend(_shields_off(body.get("shields"), current))
    severity = _saved_severity(body.get("block_severity"))
    if severity and SEVERITY_RANK[severity] > SEVERITY_RANK.get(str(now.get("block_severity", "info")), 0):
        out.append(f"Block only {severity} threats and above")
    for key, what in PROTECTING_SWITCHES.items():
        if body.get(key) is False and now.get(key, True) is not False:
            out.append(f"Stop {what}")
    # WHY: report_min_severity is the share floor AND the floor heuristic findings are flagged from (guard.reporting's
    # meets_report_threshold), so raised it flags less; a floor that could not be read reads as info (LES-159).
    floor = _saved_severity(body.get("report_min_severity"))
    if floor and SEVERITY_RANK[floor] > SEVERITY_RANK.get(_saved_severity(now.get("report_min_severity")) or "info", 0):
        out.append(f"Flag heuristic findings only at {floor} and above")
    out.extend(_categories(body.get("categories"), now.get("categories")))
    for key, judge in SECTION_JUDGES.items():   # a section another package owns (notifications)
        if key in body:
            out.extend(judge(body[key]))
    paths = body.get("protected_paths")
    if isinstance(paths, list) and not now:   # what is protected now is unknown: any new list could drop one
        out.append("Replace the protected file paths (the current list could not be read)")
    elif isinstance(paths, list):
        dropped = [p for p in now.get("protected_paths") or [] if p not in paths]
        if dropped:
            shown = f"Stop protecting {len(dropped)} file path{'s' if len(dropped) != 1 else ''} ({counted(dropped, 3)})"
            out.append(Worded(shown, dropped))
    out.extend(_shield_lists(body.get("shields"), current))
    out.extend(_prompt_text(body.get("agent_activity"), now.get("agent_activity")))
    return out


def _categories(categories: Any, current: Any) -> list[str]:
    """Each detection switched off, or flagging only from a higher severity than now."""
    out: list[str] = []
    for name, policy in (categories.items() if isinstance(categories, Mapping) else ()):
        if not isinstance(policy, Mapping):
            continue
        was = current.get(name) if isinstance(current, Mapping) else None
        was = was if isinstance(was, Mapping) else {}
        if policy.get("enabled") is False and was.get("enabled", True) is not False:
            out.append(f"Turn off {CATEGORY_LABELS.get(name, name)} detection")   # FIX-0587: the screen's name
        floor = _saved_severity(policy.get("min_severity"))
        if floor and SEVERITY_RANK[floor] > SEVERITY_RANK.get(str(was.get("min_severity", "info")), 0):
            out.append(f"Flag {CATEGORY_LABELS.get(name, name)} only at {floor} and above")
    return out


def _prompt_text(proposed: Any, current: Any) -> list[str]:
    """Starting to keep the text of prompts: a privacy change the person confirms, in plain words."""
    was = current if isinstance(current, Mapping) else {}
    if not isinstance(proposed, Mapping) or proposed.get("record_prompt_text") is not True or was.get("record_prompt_text") is True:
        return []
    days = proposed.get("history_days") or was.get("history_days") or 30
    return [PrivacyReason(f"Start keeping the text of the prompts you send to AI agents — on this Mac only, with secrets removed, for {days} days")]


def _saved_severity(raw: Any) -> Optional[str]:
    """*raw* as the settings writer saves a severity (trimmed, lower-cased, on the kernel's ladder —
    the rule of ``kernel.config_values.schema.severity``), or None when it is not one. WHY (review
    2026-11-26): ranked on its raw spelling, ``"CRITICAL"`` asked nothing yet was saved as critical."""
    text = raw.strip().lower() if isinstance(raw, str) else ""
    return text if text in SEVERITY_RANK else None


def _checked_settings(body: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """What the settings writer would save for *body*, and why it would refuse it (empty: it would not)."""
    from .. import shields
    from ..kernel import settings
    try:
        return settings.checked_settings(dict(body), shields.settings_validators())
    except Exception:   # health: allow BLE001 -- cannot tell: judge it (a possibly weakening change asks)
        return {}, []


def _shields_off(sections: Any, current: Current) -> list[str]:
    return [f"Turn off {_name(shield_id)}" for shield_id, section in (sections.items() if isinstance(sections, Mapping) else ())
            if isinstance(section, Mapping) and section.get("enabled") is False
            and (current.shields.get(shield_id) or {}).get("enabled", True) is not False]


def _shield_lists(sections: Any, current: Current) -> list[str]:
    from .. import shields
    if not isinstance(sections, Mapping):
        return []
    out: list[str] = []
    for shield_id, section in sections.items():
        if not isinstance(section, Mapping):
            continue
        now = current.shields.get(shield_id) or {}
        allow = current.allow_lists.get(shield_id)
        # An entry that can not be read now, taken out on purpose: a removal like any other.
        out += [_describe(shield_id, option, texts, False) for option, texts in shields.removals(section).items()
                if texts and (allow is None or option not in allow)]
        for option, chosen in section.items():
            if not isinstance(chosen, list):
                continue
            was = now.get(option) if isinstance(now.get(option), list) else None
            if was is None and not now:
                if allow is None or option not in allow:
                    # WHY: unknown takes the protective branch (LES-159). Judged against nothing, a removal is
                    # invisible, so emptying a protecting list saved at once; what it would remove can not be told.
                    out.append(_unknown_list(shield_id, option))
                    continue
                was = []   # an allow-list: judged against nothing, every entry is an addition and asks
            if was is None:
                continue
            # Unknown direction (allow-lists not readable) judges both ways: fails toward asking.
            # Compared as the shield reads each entry: "A.com" for a stored "a.com" changes nothing, so asks nothing.
            was_read, chosen_read = _folded(shield_id, option, was), _folded(shield_id, option, chosen)
            if allow is None or option in allow:
                added = [value for value, read in zip(chosen, chosen_read) if read not in was_read]
                if added:
                    out.append(_describe(shield_id, option, added, True))
            if allow is None or option not in allow:
                dropped = [value for value, read in zip(was, was_read) if read not in chosen_read]
                if dropped:
                    out.append(_describe(shield_id, option, dropped, False))
    return out


def _unknown_list(shield_id: str, option: str) -> str:
    """The person's sentence for a protecting list changed while what it holds now could not be read."""
    from .. import shields
    try:
        shield = shields.get(shield_id)
        label = next((field.label for field in shield.settings_fields() if field.key == option), "") if shield else ""
    except Exception:   # health: allow BLE001 -- the fields unreadable: the option's own name still says which list
        label = ""
    return f"Change {_name(shield_id)}'s list \"{label or option}\" while what it holds now could not be read"


def _folded(shield_id: str, option: str, values: list[Any]) -> list[str]:
    from .. import shields
    try:
        shield = shields.get(shield_id)
        return shield.lists().fold(option, values) if shield else [str(value) for value in values]
    except Exception:   # health: allow BLE001 -- no rule to read by: compared as written, which asks more, never less
        return [str(value) for value in values]


def _name(shield_id: str) -> str:
    from .. import shields
    try:
        return shields.shield_name(shield_id)
    except Exception:   # health: allow BLE001 -- the registry unreadable: the id still names it
        return shield_id


def _describe(shield_id: str, option: str, values: list[Any], added: bool) -> str:
    """The person's sentence for a weakening list change (KI-538: words, not internal ids)."""
    from .. import shields
    shown = [str(value) for value in values]
    try:
        return Worded(shields.describe_change(shield_id, option, shown, added), shown)
    except Exception:   # health: allow BLE001 -- a describer failed: a plain sentence still asks
        verb = "Allow" if added else "Remove"
        return Worded(f"{verb} {counted(shown)} ({option} in {shield_id})", shown)


def _agents(body: Mapping[str, Any], _current: Current) -> list[str]:
    targets = body.get("targets") if isinstance(body.get("targets"), list) else []
    asked = [_stop_protecting(item) for item in targets if isinstance(item, Mapping) and item.get("enabled") is False]
    return [reason for reason in asked if reason]


def _stop_protecting(item: Mapping[str, Any]) -> str:
    """The question for switching the agent *item* names off ("": it is off already), by the folder found for it (``attach.found_agent``), never by the
    request's own spelling alone: the route switches that same agent."""
    from .. import attach
    kind, target = str(item.get("kind") or ""), str(item.get("target") or "").strip()
    if not target:
        return f"Stop protecting {product_name(kind)}"
    found = attach.found_agent(kind, target)
    if found is None:
        return Worded(f"Stop protecting {named(target)} (no agent found there)", [target])
    if found.on is False:
        return ""
    listed = "" if found.place == str(found.path) else f" (listed as {named(found.path)})"
    return Worded(f"Stop protecting {named(found.place)}{listed}", [found.place, found.path])


#: Added to "Stop protecting <agent>" when File Shield's sandbox still starts that agent (FIX-0581):
#: the hooks and the sandbox are two switches, and the person decides knowing which stays on.
SANDBOX_STAYS = ("its hooks only: its sandbox stays on, so its command still starts it inside Blackbox's sandbox "
                 "(File Shield's own switch)")


def _agent_hooks(body: Mapping[str, Any], _current: Current) -> list[str]:
    if body.get("enabled") is not False:
        return []
    from ..shields import sandboxed_agents
    in_sandbox = body.get("kind") in sandboxed_agents()
    return [f"Stop protecting {product_name(str(body.get('kind')))}" + (f" — {SANDBOX_STAYS}" if in_sandbox else "")]


#: What the person confirms for a Stop (FIX-0617): everything it switches off, said once.
STOP_REASON = ("Stop Blackbox: every agent's hooks pass everything and record nothing, and agents you start "
               "from now on run outside Blackbox's sandbox, until you start it again")


def _protection_stop(body: Mapping[str, Any], _current: Current) -> list[str]:
    return [STOP_REASON] if body.get("stopped") is True else []


#: What the person confirms to believe a smaller list of verified threat assets the node has not proven.
ACCEPT_LISTING_REASON = ("Accept that verified threat records the DKG node listed before are gone: lookups stop "
                         "checking against them, even if the node's store lost them")


def _accept_listing(_body: Mapping[str, Any], _current: Current) -> list[str]:
    return [ACCEPT_LISTING_REASON]


def _custom_forget(body: Mapping[str, Any], _current: Current) -> list[str]:
    """Forgetting which program a ``custom:<name>`` agent is bound to lets the NEXT program that uses the name become
    it (its permissions and rules): always the person's to confirm. The engine checks the name is bound first."""
    name = str(body.get("name") or "")
    return [Worded(f"Let the next program that uses the name custom:{named(name)} become that agent, with its "
                   "permissions and rules", [name])] if name else []


Judge = Callable[[Mapping[str, Any], Current], list[str]]
JUDGES: dict[str, Judge] = {
    SETTINGS_ROUTE: _settings,
    AGENTS_ROUTE: _agents,
    HOOKS_ROUTE: _agent_hooks,
    STOP_ROUTE: _protection_stop,
    ACCEPT_LISTING_ROUTE: _accept_listing,
    CUSTOM_FORGET_ROUTE: _custom_forget,
    silencing.SHOW_NOTICES_ROUTE: silencing.show_notices,
    silencing.SKIP_NOTICES_ROUTE: silencing.skip_notices,
}


def gated(route: str) -> bool:
    """True when a POST to *route* may turn protection down (it is then judged)."""
    if route in JUDGES:
        return True
    write = shield_write(route)
    if write is None:
        return False
    from .. import shields
    return shields.write_weakening(write[0], write[1], {}) is not None


def bound_body(route: str, payload: Any, body: bytes) -> bytes:
    """The bytes an approval of the change on *route* binds: *body*, or — for a shield write with fields it never lets
    an approval keep (``ShieldApi.unbound``: a release code) — the payload without them, as canonical JSON."""
    write = shield_write(route)
    if write is None or not isinstance(payload, Mapping):
        return body
    from .. import shields
    shield = shields.get(write[0])
    unbound = shield.api.unbound.get(write[1], frozenset()) if shield is not None and shield.api is not None else ()
    if not any(name in payload for name in unbound):
        return body
    kept = {name: value for name, value in payload.items() if name not in unbound}
    return json.dumps(kept, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def judge(route: str, body: Any, current: Current) -> Verdict:
    """The one check of the change on *route*: its problems, or — when it has none — its reasons."""
    saved, problems = _checked_settings(body) if route == "/api/settings" and isinstance(body, Mapping) else ({}, [])
    if problems:
        return Verdict(problems=tuple(problems))
    found = tuple(_reasons(route, body, current))
    return Verdict(reasons=found, meaning=meaning_of(found, saved))


def reasons(route: str, body: Any, current: Current) -> list[str]:
    """Why the change on *route* weakens protection (empty: it does not, or it is invalid)."""
    return list(judge(route, body, current).reasons)


def _reasons(route: str, body: Any, current: Current) -> list[str]:
    if not isinstance(body, Mapping):
        return []
    route_judge = JUDGES.get(route)
    if route_judge is not None:
        return route_judge(body, current)
    write = shield_write(route)
    if write is None:
        return []
    from .. import shields
    return shields.write_weakening(write[0], write[1], body) or []
