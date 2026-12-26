"""The engine's protection settings and each agent's protection: read, and changed through the approvals judge like
the dashboard's own Save (``changes.through_approvals`` on ``/api/settings`` and ``/api/agents/protection``).

Usage::

    settings(wiring)                                    # -> models.Settings (raises NotRead while "starting")
    update_settings(models.SettingsChange(mode="audit"))  # -> changes.Outcome (value: models.Settings)
    protect_agent("hermes-1a2b3c4d5e6f", models.AgentProtection(on=False))   # -> Outcome | None (no such agent)
    set_agent_hooks("claude-code", models.AgentProtection(on=False))  # -> Outcome | None (no such coding agent)
    shield_settings("network-shield")                   # -> models.ShieldSettingsForm | None (no such shield)
    update_shield_settings("network-shield", models.ShieldSettingsChange(enabled=True))   # -> Outcome | None

Only what v1 names is written (mode, block severity, the notification policy's fields, and the Settings screen's other
fields in ``engine.protection_settings``: the detection categories and the rest): the sharing switch is never one
(DEC-275), so a v1 change can not opt the person in. The notification policy is read whole; a change of it keeps every
field it does not name, and is checked by ``notify``'s own validator before it is judged (a malformed one is refused,
never held). Turning protection down — Audit, a higher block severity, notices or security notices off, an agent muted,
a detection category off or flagging from a higher severity, an agent no longer protected — is held for the person
(the notifications judge is ``notify``'s).

A shield's settings form is exactly what the dashboard's Settings draws for it (``shields.settings_view``), and its
change is the dashboard's own Save of that shield's section (``{"shields": {id: section}}`` naming only what changes),
judged the same way: switching a shield off, picking less, allowing more or protecting less waits for the person.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Optional

from . import models, protection_settings, readings
from .changes import Outcome, judged_as, through_approvals

if TYPE_CHECKING:
    from .wiring import Wiring

#: The notification policy's fields, as ``models.NotificationPolicy`` and ``notify.Policy`` both name them.
NOTIFICATION_FIELDS = ("enabled", "security", "lifecycle", "digest", "watched", "details", "quiet_hours", "per_minute",
                       "muted_agents", "digest_minutes")


class NotRead(Exception):
    """The saved settings could not be read: never a guessed mode. ``starting`` is true while they were simply not
    read YET (the engine is starting); false when a read was tried and failed (the config file can not be read or
    parsed: the message names which, in plain words — the person must fix it, waiting will not help) or the saved mode
    itself can not be read."""

    def __init__(self, message: str, *, starting: bool) -> None:
        super().__init__(message)
        self.starting = starting


class NotApplied(Exception):
    """The change was decided but could not be saved (the words say why)."""


def settings(wiring: Optional[Wiring] = None) -> models.Settings:
    """The settings now; *wiring* (the app's) says whether sharing is on (None without one: could not tell)."""
    from .. import notify
    from ..kernel import settings as saved
    view = saved.read_settings()
    if view.get("starting"):
        from ..kernel import config
        unreadable = config.settings_unread_reason()
        if unreadable:   # a read was tried and failed: the person must fix the file, waiting will not help
            raise NotRead(f"the saved settings can not be used: {unreadable}", starting=False)
        raise NotRead("the settings are still being read", starting=True)
    if view.get("mode") not in models.choices(models.Settings, "mode"):
        raise NotRead("the saved mode can not be read", starting=False)
    policy = notify.read_policy()
    from . import conversation
    return models.Settings(mode=view["mode"], block_severity=view["block_severity"],
                           notifications=models.NotificationPolicy(**{name: getattr(policy, name)
                                                                      for name in NOTIFICATION_FIELDS}),
                           conversation_text=conversation.serving(), conversation_text_until=conversation.on_until(),
                           auto_attach=view["auto_attach"] if isinstance(view.get("auto_attach"), bool) else None,
                           record_prompt_text=(view.get("agent_activity") or {}).get("record_prompt_text") is True,
                           history_days=int((view.get("agent_activity") or {}).get("history_days") or 30),
                           **protection_settings.read(view, wiring.sharing_on() if wiring is not None else None))


def _settings_payload(change: models.SettingsChange) -> dict[str, Any]:
    from .. import notify
    payload: dict[str, Any] = {name: value for name, value in (("mode", change.mode),
                                                                ("block_severity", change.block_severity)) if value}
    if change.notifications is not None:
        named = {name: getattr(change.notifications, name) for name in NOTIFICATION_FIELDS}
        payload["notifications"] = {**notify.read_policy().as_json(),
                                    **{name: list(value) if isinstance(value, tuple) else value
                                       for name, value in named.items() if value is not None}}
    if change.conversation_text is not None:   # the section's own validator refuses any other word (DEC-290)
        payload["conversation_text"] = {"serve": change.conversation_text}
    if change.auto_attach is not None:   # off is a protecting switch the approvals judge holds for the person
        payload["auto_attach"] = bool(change.auto_attach)
    activity = {name: value for name, value in (("record_prompt_text", change.record_prompt_text),
                                                 ("history_days", change.history_days)) if value is not None}
    if activity:   # deep-merged by the writer; recording on is a privacy change the judge holds (approvals.weakening)
        payload["agent_activity"] = activity
    payload.update(protection_settings.payload(change))   # the Settings screen's other fields (raises BadRecord)
    return payload


def attach_coverage() -> models.AgentAttachCoverage:
    """The coverage bar (``attach.coverage``): the switch, the agents not protected, the recent automatic ones."""
    from .. import attach
    view = attach.coverage()

    def agent(row: Any) -> models.AttachedAgent:
        return models.AttachedAgent(kind=str(row.get("kind") or ""), target=str(row.get("target") or ""),
                                    label=str(row.get("label") or ""), seq=int(row.get("seq") or 0), at=float(row.get("at") or 0))
    auto = view.get("auto_attach")
    return models.AgentAttachCoverage(auto_attach=auto if isinstance(auto, bool) else None,
                                      unprotected=tuple(agent(row) for row in view.get("unprotected") or ()),
                                      recent=tuple(agent(row) for row in view.get("recent") or ()))


def protect_all() -> models.AgentProtectAll:
    """"Protect every agent, now and later" (``attach.protect_all``): it only strengthens, so nothing waits. A save that
    failed raises :class:`NotApplied`; agents it could not protect are in ``errors``."""
    from .. import attach
    done = attach.protect_all()
    if not done["saved"]:
        raise NotApplied("; ".join(done["errors"]))
    return models.AgentProtectAll(protected=int(done["protected"]), errors=tuple(str(error) for error in done["errors"]))


def update_settings(change: models.SettingsChange, wiring: Optional[Wiring] = None) -> Outcome:
    from .. import audit, notify, shields
    from ..kernel import settings as saved
    payload = _settings_payload(change)
    problems = notify.policy_problems(payload["notifications"]) if "notifications" in payload else []
    if problems:   # WHY before the judge: a mute of an agent there is not would otherwise wait for the person first
        return Outcome(problems=tuple(problems))

    def apply() -> models.Settings:
        from . import conversation
        was = conversation.serving()
        with audit.protection_log.mode_switch("engine"), audit.protection_log.noting_new_agents():
            result = saved.write_settings(payload, validators=shields.settings_validators())
        if not result.get("ok"):
            raise NotApplied("; ".join(result.get("errors") or ["the settings could not be saved"]))
        if change.conversation_text is not None and not conversation.stamp(was):
            # WHY say so: "on" without its stamp reads off (the gate's protective branch) — never on without an end
            raise NotApplied("the conversation-text switch was saved, but its end time could not be: it reads off")
        return settings(wiring)
    return through_approvals(judged_as("settings.update"), payload, apply)


def shield_settings(shield_id: str) -> Optional[models.ShieldSettingsForm]:
    """*shield_id*'s settings form and saved values; None for a shield there is not."""
    from .. import shields
    view = shields.settings_view().get(shield_id)
    if not isinstance(view, dict):
        return None
    mode, fields = dict(view.get("mode") or {}), [dict(field) for field in view.get("fields") or ()]
    keys = [str(field.get("key") or "") for field in fields]
    return models.ShieldSettingsForm(
        id=shield_id, enabled=mode.get("enabled") is True,
        fields=tuple(models.read_record(models.ShieldSettingField, field) for field in fields),
        values=tuple(models.ShieldSettingValues(key=key, values=tuple(str(value) for value in mode[key]))
                     for key in keys if key != "enabled" and isinstance(mode.get(key), (list, tuple))),
        problems=tuple(str(problem) for problem in mode.get("problems") or ())
        + (("its saved settings could not be read: it keeps protecting with the last settings it read well, or its "
            "built-in protection, until they are repaired; every change to it waits for you",)
           if mode.get("unreadable") else ()),
        unreadable=tuple(models.ShieldSettingUnread(option=str(row.get("option") or ""), text=str(row.get("text") or ""),
                                                    shown=str(row.get("shown") or row.get("text") or ""),
                                                    why=str(row.get("why") or ""))
                         for row in view.get("unreadable") or () if isinstance(row, dict)))


def _shield_section(form: models.ShieldSettingsForm, change: models.ShieldSettingsChange) -> dict[str, Any]:
    """The Save's section for *change*: only what it names. A key the form has no field for, or the engage switch
    named as values, is refused (ValueError: the handler's 400)."""
    keys = {field.key for field in form.fields if field.kind != "toggle"}
    section: dict[str, Any] = {} if change.enabled is None else {"enabled": change.enabled}
    for each in (*change.values, *change.remove_unreadable):
        if each.key not in keys:
            raise ValueError(f"{form.id} has no setting {each.key!r} that takes values")
    section.update({each.key: list(each.values) for each in change.values})
    if change.remove_unreadable:
        section["remove_unreadable"] = {each.key: list(each.values) for each in change.remove_unreadable}
    return section


def update_shield_settings(shield_id: str, change: models.ShieldSettingsChange) -> Optional[Outcome]:
    """Save *change* to *shield_id*'s settings through the approvals judge; None for a shield there is not."""
    from .. import shields
    from ..kernel import settings as saved
    form = shield_settings(shield_id)
    if form is None:
        return None
    payload = {"shields": {shield_id: _shield_section(form, change)}}

    def apply() -> models.ShieldSettingsForm:
        result = saved.write_settings(payload, validators=shields.settings_validators())
        if not result.get("ok"):
            raise NotApplied("; ".join(result.get("errors") or ["the settings could not be saved"]))
        return shield_settings(shield_id) or form
    return through_approvals(judged_as("shields.update_settings"), payload, apply)


def protect_agent(agent_id: str, change: models.AgentProtection) -> Optional[Outcome]:
    """Protect the agent *agent_id* (``readings.agent_id``) or stop protecting it; None when there is none."""
    from .. import attach
    row = next((each for each in attach.agents() if readings.agent_record(each).id == agent_id and each.get("target")),
               None)
    if row is None:
        return None
    payload = {"targets": [{"kind": row["kind"], "target": row["target"], "enabled": bool(change.on)}]}

    def apply() -> models.Agent:
        done = attach.apply_switches(attach.switches(payload["targets"]))
        if not done or not all(each.get("ok") for each in done):
            raise NotApplied(next((str(each.get("error")) for each in done if each.get("error")),
                                  "the agent's protection could not be changed"))
        return readings.agent_record({**row, "protected": bool(change.on)})
    return through_approvals(judged_as("agents.protect"), payload, apply)


def forget_custom(agent_id: str) -> Optional[Outcome]:
    """The person re-trusts the developer's agent *agent_id* (``custom:<name>``): its binding is forgotten, so the
    next use from the person's own program binds it again — held for the person (``approvals.CUSTOM_FORGET_ROUTE``).
    None when no such name is bound."""
    from . import custom_agents
    name = agent_id[len(custom_agents.PREFIX):] if agent_id.startswith(custom_agents.PREFIX) else ""
    if name not in custom_agents.bound():
        return None
    payload = {"name": name}

    def apply() -> models.Agent:
        custom_agents.forget(name)
        return models.Agent(id=agent_id, name=name, installed=False, protected=False, custom=True, kind="custom")
    return through_approvals(judged_as("agents.forget"), payload, apply)


def set_agent_hooks(agent: str, change: models.AgentProtection) -> Optional[Outcome]:
    """Install coding agent *agent*'s hooks (``agent_hooks.set_protection``) or remove them, judged as the dashboard's
    ``/api/agent-hooks/protection``: removing waits for the person, installing applies at once. None for an agent
    Blackbox's hooks do not know; :class:`NotApplied` with the editor's words when the config could not be written."""
    from .. import agent_hooks
    if agent not in agent_hooks.KINDS:
        return None
    payload = {"kind": agent, "enabled": bool(change.on)}

    def apply() -> models.AgentHooksChanged:
        done = agent_hooks.set_protection(agent, bool(change.on))
        if not done.get("ok"):
            raise NotApplied(str(done.get("note") or done.get("error") or "the agent's hooks could not be changed"))
        return models.AgentHooksChanged(agent=agent, enabled=bool(change.on), target=str(done.get("target") or ""),
                                        note=str(done.get("note") or ""), trust_required=done.get("trust_required") is True)
    return through_approvals(judged_as("agents.set_hooks"), payload, apply)


def protection_state() -> models.ProtectionState:
    from ..kernel import protection_stop
    return models.ProtectionState(stopped=bool(protection_stop.stopped()), since=protection_stop.since() or None)


def set_protection(change: models.ProtectionChange) -> Outcome:
    """The person's Stop (``kernel.protection_stop``, FIX-0617), judged as the dashboard's: a Stop is held for the
    person, a Start applies at once."""
    from .. import audit
    payload = {"stopped": bool(change.stopped)}

    def apply() -> models.ProtectionState:
        if change.stopped:
            audit.protection_log.stop_protection()
        else:
            audit.protection_log.start_protection("engine")
        return protection_state()
    return through_approvals(judged_as("protection.set"), payload, apply)


def accept_listing() -> Outcome:
    """Believe a smaller verified listing the node has not proven (``ruleset.live.asset_listing``): always held."""
    from .. import ruleset

    def apply() -> models.ListingAccepted:
        done = ruleset.live.asset_listing.accept_all()
        return models.ListingAccepted(accepted=int(done.accepted), still_listed=int(done.still_listed))
    return through_approvals(judged_as("threats.accept_listing"), {}, apply)


__all__ = [
    "NOTIFICATION_FIELDS",
    "NotApplied",
    "NotRead",
    "accept_listing",
    "forget_custom",
    "protect_agent",
    "protection_state",
    "set_agent_hooks",
    "set_protection",
    "settings",
    "update_settings",
]
