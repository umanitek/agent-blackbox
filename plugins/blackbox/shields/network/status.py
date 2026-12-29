"""Network Shield's dashboard card: each protection, where it runs, and whether it is working.

Agent network lockdown runs inside Blackbox's own guard, so it is active whenever it is on.
DNS Shield, the Threat Firewall, cutting connections and SSH lockdown are applied by the system
protection helper (:mod:`.helper`): without it a row says so plainly; with it, a switched-on
protection is shown active ONLY while the helper reports it active (its report is fresh,
:data:`.protect.enforcer_status.STALE_AFTER_SECONDS`) — never on the setting alone.

An add-on may decorate the card (``ShieldExtension.status``).
"""

from __future__ import annotations

from typing import Any, Mapping

from ...kernel import system_helper
from ...kernel.config import load_blackbox_config
from ..contract import ShieldMode, ShieldStatus, StatusRow, StatusSection
from . import helper, mode as mode_module
from .. import helper_link
from .protect import blocklists, enforcer_status

#: How a person installs the helper on this OS (KI-661).
HELPER_HOW = system_helper.INSTALL_HOW


#: What each protection does, for its row.
WHAT = {
    mode_module.DNS: ("Refuses the verified threat graph's malicious domains (and the lists you chose) "
                     "for every app that uses this machine's DNS settings."),
    mode_module.FIREWALL: ("Drops traffic to and from the verified threat graph's malicious IP addresses, and refuses "
                           "the address-and-port pairs it lists on that port (Linux only)."),
    mode_module.CUT: "Ends connections already open to listed addresses.",
    mode_module.SSH_LOCKDOWN: "Only the addresses or networks you allow may SSH in.",
}
#: The helper's report key that says each protection is applied.
ACTIVE_KEY = {mode_module.DNS: "dns_active", mode_module.FIREWALL: "firewall_active",
              mode_module.CUT: "cut_active", mode_module.SSH_LOCKDOWN: "ssh_lockdown_active"}


def _row(protection: str, mode: ShieldMode, applied: Mapping[str, Any]) -> StatusRow:
    name = mode_module.PROTECTION_NAMES[protection]
    on = protection in mode_module.protections(mode)
    if protection == mode_module.LOCKDOWN:
        if not on:
            return StatusRow(icon="○", state="off", text=f"{name} is off", sub="AI agents may reach any host.")
        return StatusRow(icon="●", state="active", text=f"{name} is active",
                         sub=f"In Block mode, an agent's tool call may name only the {len(mode_module.agent_hosts(mode))} hosts you allow, "
                             f"this machine and the local network. {mode_module.CHECK_LIMIT}")
    if mode_module.needs_helper(protection):
        return StatusRow(icon="↓", state=mode_module.NEEDS_HELPER, text=f"{name} needs the system protection helper",
                         sub=f"{WHAT[protection]} {HELPER_HOW}")
    if not on:
        return StatusRow(icon="○", state="off", text=f"{name} is off", sub=WHAT[protection])
    if not applied.get(ACTIVE_KEY[protection]):
        error = (applied.get("errors") or {}).get(protection.replace("-", "_"))
        if error:
            return StatusRow(icon="!", state="warn", text=f"{name} could not be applied", sub=f"The helper says: {error}")
        return StatusRow(icon="!", state="waiting", text=f"{name} is on, waiting for the system protection helper",
                         sub="The helper has not reported it applied yet. If this stays, start or repair the helper.")
    return StatusRow(icon="●", state="active", text=f"{name} is active", sub=WHAT[protection])


#: What to do when the helper and this Blackbox do not share a key (helper/PLAN.md).
PAIR_HOW = ("Reinstall it to pair them: run Blackbox's installer with --system-protection, or use "
            "a companion app that installs the helper. macOS asks for your admin password once.")


def _helper_rows(applied: Mapping[str, Any]) -> tuple[StatusRow, ...]:
    """The helper's health beyond running: pairing, pf, its resolver, its last error."""
    rows = []
    if applied.get("pf_enabled") is False:
        rows.append(StatusRow(icon="!", state="warn", text="The macOS packet filter is off",
                              sub="The Threat Firewall, cutting and SSH lockdown cannot work until the helper turns it back on."))
    if applied.get("resolver_ok") is False:
        rows.append(StatusRow(icon="!", state="warn", text="DNS Shield's resolver is not answering",
                              sub="The helper keeps your previous DNS servers until it answers again."))
    if (applied.get("errors") or {}).get("endpoints"):
        # An OS whose firewall can not hold address-and-port pairs says so (LES-160), never "active".
        rows.append(StatusRow(icon="!", state="warn", text="Listed address-and-port pairs are not refused here",
                              sub=f"The helper says: {applied['errors']['endpoints']}. Listed addresses and domains still are."))
    if applied.get("last_error"):
        rows.append(StatusRow(icon="!", state="warn", text="The helper reported a problem", sub=str(applied["last_error"])))
    return tuple(rows)


def _helper_section(applied: Mapping[str, Any]) -> StatusSection:
    pairing = helper_link.pairing()
    if not helper.installed():
        skipped = system_helper.skipped_on_purpose()
        row = StatusRow(icon="↓", state=mode_module.NEEDS_HELPER,
                        text="System protection helper not installed" + (" (skipped on purpose)" if skipped else ""),
                        sub=("The install left it out on purpose (for tests). " if skipped else "") + HELPER_HOW)
    elif pairing != helper_link.PAIRED:
        # A keyed helper refuses every plan this Blackbox cannot sign: say so, with the fix.
        text = ("System protection helper not paired" if pairing == helper_link.NOT_PAIRED
                else "System protection helper's key file is damaged")
        row = StatusRow(icon="!", state="warn", text=text, sub=PAIR_HOW)
    elif applied.get("running"):
        row = StatusRow(icon="●", state="active", text="System protection helper running",
                        sub=f"{applied.get('blocked_total', 0):,} lookups refused · {applied.get('firewall_dropped', 0):,} "
                            f"packets dropped · {applied.get('cut_total', 0):,} connections cut")
    else:
        row = StatusRow(icon="!", state="waiting", text="System protection helper installed but not reporting",
                        sub="It may be starting. If this stays, repair it from the installer or the companion app that installed it.")
    return StatusSection("System protection helper", "The small root helper that applies DNS Shield, the Threat "
                         "Firewall, cutting and SSH lockdown.", (row, *_helper_rows(applied)))


def _list_rows(mode: ShieldMode) -> tuple[StatusRow, ...]:
    """A row per public list chosen: the names it blocks, or — loudly — that it blocks nothing and why (BB-092)."""
    chosen = set(mode_module.option(mode, mode_module.OPT_LISTS)) if mode.enabled else set()
    rows = []
    for pack in (pack for pack in mode_module.list_packs() if pack.id in chosen):
        now = blocklists.state(pack)
        if now.names and now.refused:
            rows.append(StatusRow(icon="!", state="warn", text=f"{pack.name}: using the copy from {now.copy_date} ({now.names:,} names)",
                                  sub=f"The newest download was not taken: {now.refused}. If the list really is smaller now, "
                                      "accept its new size on Network Shield's page."))
        elif now.names:
            rows.append(StatusRow(icon="●", state="active", text=f"{pack.name}: {now.names:,} names",
                                  sub="Refused through DNS Shield and the agents' guard."))
        else:
            rows.append(StatusRow(icon="!", state="warn", text=f"{pack.name} could not be downloaded: it blocks nothing",
                                  sub=f"The list {now.problem}. Blackbox tries again every day."))
    return tuple(rows)


def build(mode: ShieldMode) -> ShieldStatus:
    """The card for *mode*."""
    applied = enforcer_status.summary(wanted=mode_module.protections(mode))
    rows = tuple(_row(protection, mode, applied) for protection in mode_module.PROTECTIONS)
    lists = _list_rows(mode)
    return ShieldStatus(shield_id=mode_module.SHIELD_ID, mode=mode, blocking=load_blackbox_config().mode == "block",
                        sections=(StatusSection("Protections", "What Network Shield runs on this machine.", rows),
                                  *((StatusSection("Lists you chose", "The public lists Network Shield also blocks.", lists),) if lists else ()),
                                  _helper_section(applied)))
