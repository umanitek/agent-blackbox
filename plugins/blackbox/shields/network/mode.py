"""Network Shield's setting: on or off, which protections, which public lists, and the lists the
operator keeps (allow, block, and the hosts an AI agent may reach under lockdown).

Product decision (2026-11-20): Network Shield is the second shield, switched on in the
app like Trader Shield. Off (the default) it watches nothing and blocks nothing.

What runs where (product decision, 2026-11-21): agent network lockdown and the block list run in Blackbox's
own guard, so they always work. DNS Shield, the Threat Firewall, cutting connections and SSH
lockdown are decided here too, and applied by the system protection helper (:mod:`.helper`) — a
small root daemon Blackbox's installer offers (or a companion app installs); without it they say
so (:func:`needs_helper`). An add-on may add richer views on top. The setting is ONE shape
either way, so installing the helper keeps every choice.

Config, under ``plugins.entries.blackbox``::

    shields:
      network-shield:
        enabled: true
        protections: [dns, firewall, lockdown]   # which protections run (default: [dns])
        lists: [hagezi-multi]                    # public block lists (packs) to add to DNS
        allow: [example.com, 203.0.113.4]        # never blocked by Network Shield
        block: [tracker.example]                 # refused in a tool call; names also by DNS Shield, IPs by the firewall, while on
        agent_hosts: [github.com, pypi.org]      # under lockdown, the hosts a tool call may name
        ssh_allow: [192.168.1.0/24]              # under SSH lockdown, who may SSH in

The protections:

* ``dns`` — DNS Shield: the enforcer answers every lookup and refuses the verified graph's
  malicious domains (always), the chosen public lists and the block list;
* ``firewall`` — Threat Firewall: the enforcer drops traffic to and from the verified graph's
  malicious IP addresses, system-wide;
* ``lockdown`` — agent network lockdown: an AI agent's tool call that names a host not on
  ``agent_hosts`` (or on ``block``) is a finding — refused in Block mode, by Blackbox's own guard. It reads
  the call only: what a script or program the call starts reaches by itself is not checked (:data:`CHECK_LIMIT`);
* ``cut`` — cut malicious connections: a connection this machine already has open to one of the
  verified graph's malicious IP addresses is cut by the enforcer, and the address stays blocked
  while this is on (the Threat Firewall stops new ones; this ends the ones already open);
* ``ssh-lockdown`` — SSH lockdown: the enforcer refuses SSH into this machine except from the
  addresses and networks on ``ssh_allow`` (and from this machine itself). An empty list means
  nobody may SSH in.

While the shield is on, the enforcer also watches SSH (new and ended sessions into this
machine, whether Remote Login is on) and the files that decide who may log in or where names go
(``authorized_keys``, ``known_hosts``, ``~/.ssh/config``, ``/etc/hosts``, ``sshd_config``), and
reports each change at once — never a file's contents (:mod:`.watch`).

The mode is the shields contract's :class:`~..contract.ShieldMode` (options as tuples).

Usage::

    mode = current()
    protections(mode)          # ("dns", "lockdown")
    agent_hosts(mode)          # ("github.com", ...)
"""

from __future__ import annotations

import ipaddress
from dataclasses import replace
from typing import Any, Iterable, Mapping, Optional

from ...kernel import threat_ids
from .. import extensions
from ..contract import Pack, SettingField, SettingOption, ShieldMode
from ..setting_lists import EVERY_CHOICE, EntryReader, ListRule, StoredLists, full, kept, saved_lists, saved_section, strict

SHIELD_ID = "network-shield"
DNS, FIREWALL, LOCKDOWN, CUT, SSH_LOCKDOWN = "dns", "firewall", "lockdown", "cut", "ssh-lockdown"
PROTECTIONS = (DNS, FIREWALL, LOCKDOWN, CUT, SSH_LOCKDOWN)
PROTECTION_NAMES = {DNS: "DNS Shield", FIREWALL: "Threat Firewall", LOCKDOWN: "Agent network lockdown",
                    CUT: "Cut malicious connections", SSH_LOCKDOWN: "SSH lockdown"}
#: The option keys.
OPT_PROTECTIONS, OPT_LISTS, OPT_ALLOW, OPT_BLOCK, OPT_AGENT_HOSTS = "protections", "lists", "allow", "block", "agent_hosts"
OPT_SSH_ALLOW = "ssh_allow"
#: SSH access's own keys in this section (:mod:`.ssh_access`): its level and approved entries. They
#: are written only through its own endpoint (which asks the person before turning protection down),
#: never through the general settings route, and every other write carries them over unchanged.
OPT_SSH_LEVEL, OPT_SSH_APPROVED = "ssh_level", "ssh_approved"
SSH_ACCESS_KEYS = (OPT_SSH_LEVEL, OPT_SSH_APPROVED)
#: Most sources ``ssh_allow`` may hold.
MAX_SSH_ALLOW = 100
#: The pattern Settings checks each ``ssh_allow`` line against (an IP address or a network).
SOURCE_PATTERN = r"^[0-9A-Fa-f.:]{2,45}(/[0-9]{1,3})?$"
#: The protections that run in Blackbox's own guard — with this plugin alone.
IN_GUARD = (LOCKDOWN,)
#: The option status Settings shows for a protection that needs the system protection helper.
NEEDS_HELPER = "needs-helper"


def needs_helper(protection: str) -> bool:
    """True for a protection the system protection helper applies, while it is not installed (an
    extension may also unlock one — :func:`..extensions.unlocked`)."""
    from . import helper   # lazy: mode is imported by everything in the shield
    return (protection not in IN_GUARD and protection not in extensions.unlocked(SHIELD_ID)
            and not helper.installed())


def default_protections() -> tuple[str, ...]:
    """What a first switch-on runs: DNS Shield where the helper can apply it, else agent lockdown
    — the part that needs nothing more (the shield is never on doing nothing)."""
    return (DNS,) if not needs_helper(DNS) else (LOCKDOWN,)
#: Most entries each list the operator keeps may hold.
MAX_ENTRIES = {OPT_ALLOW: 500, OPT_BLOCK: 500, OPT_AGENT_HOSTS: 200}
#: What an AI agent may reach under lockdown until the operator edits the list: the code hosts,
#: package registries and model APIs a coding agent needs (each one with all its subdomains).
DEFAULT_AGENT_HOSTS = (
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
    "npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org", "crates.io", "rubygems.org",
    "golang.org", "proxy.golang.org", "anthropic.com", "openai.com", "googleapis.com", "openrouter.ai",
)
#: The pattern Settings checks each typed line against (the validator is still the authority).
ENTRY_PATTERN = r"^[A-Za-z0-9._:-]{2,253}$"

#: The public block lists Network Shield ships (its ``lists/`` folders, a test holds them equal): the catalogue the
#: read-only view names a list by. WHY a list of its own: a list folder an add-on or the person adds beside these
#: loads the same way, and its id and name are theirs (DEC-332).
BUILT_IN_LISTS = frozenset({"hagezi-multi", "oisd-small"})
#: The public block lists (packs), handed in once by the shield (:func:`use_packs`).
_packs: tuple[Pack, ...] = ()


def use_packs(packs: Iterable[Pack]) -> None:
    """Set the list packs the mode chooses from (the shield calls this once, at import)."""
    global _packs
    _packs = tuple(packs)


def list_packs() -> tuple[Pack, ...]:
    """Every list pack in display order."""
    return _packs


def supported_lists() -> dict[str, str]:
    """The public lists that can be chosen now: pack id -> display name."""
    return {pack.id: pack.name for pack in _packs if pack.status == "supported"}


def normalise_entry(value: Any) -> Optional[str]:
    """A domain (lower case, IDNA) or an IP address in canonical form; None for anything else."""
    text = str(value or "").strip().lower().rstrip(".")
    if not text or len(text) > 253:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    domain = threat_ids.normalize_ioc_value("domain", text)
    labels = domain.split(".")
    if domain.replace(".", "").isdigit():
        return None   # WHY: all digits yet no address (999.1.1.1): no name, and no firewall entry either
    if len(labels) < 2 or not all(label and len(label) <= 63 and all(c.isalnum() or c in "-_" for c in label)
                                  for label in labels):
        return None
    return domain


def normalise_source(value: Any) -> Optional[str]:
    """An IP address or network (``192.168.1.0/24``) in canonical form; None for anything else.
    A bare address is kept as an address; host bits of a network are cleared."""
    text = str(value or "").strip()
    if not text or len(text) > 49:
        return None
    try:
        return str(ipaddress.ip_address(text)) if "/" not in text else str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return None


def build(enabled: bool = False, protections: Optional[tuple[str, ...]] = None, lists: tuple[str, ...] = (),
          allow: tuple[str, ...] = (), block: tuple[str, ...] = (),
          agent_hosts: Optional[tuple[str, ...]] = None, ssh_allow: tuple[str, ...] = ()) -> ShieldMode:
    """Network Shield's mode (None: the defaults)."""
    return ShieldMode(enabled=enabled, options={
        OPT_PROTECTIONS: default_protections() if protections is None else protections,
        OPT_LISTS: lists, OPT_ALLOW: allow, OPT_BLOCK: block,
        OPT_AGENT_HOSTS: DEFAULT_AGENT_HOSTS if agent_hosts is None else agent_hosts,
        OPT_SSH_ALLOW: ssh_allow,
    })


def protections(mode: ShieldMode) -> tuple[str, ...]:
    """The protections *mode* runs (empty while the shield is off)."""
    return tuple(mode.options.get(OPT_PROTECTIONS, ())) if mode.enabled else ()


def option(mode: ShieldMode, key: str) -> tuple[str, ...]:
    """One list option of *mode* (``lists``, ``allow``, ``block``, ``agent_hosts``, ``ssh_allow``)."""
    return tuple(mode.options.get(key, ()))


def agent_hosts(mode: ShieldMode) -> tuple[str, ...]:
    return option(mode, OPT_AGENT_HOSTS)


def _choice_reader(allowed: Iterable[str]) -> EntryReader:
    allowed = frozenset(allowed)

    def read(item: Any) -> Optional[str]:
        chosen = str(item or "").strip().lower()
        return chosen if chosen in allowed else None
    return read


def _choices(raw: Any, allowed: Iterable[str]) -> Optional[tuple[str, ...]]:
    """*raw* as allowed ids in order, deduplicated; None when it is not such a list."""
    allowed = tuple(allowed)
    return strict(raw, _choice_reader(allowed), len(allowed))


def _entries(raw: Any, key: str) -> Optional[tuple[str, ...]]:
    """*raw* as normalised domains / IPs, deduplicated; None when anything in it is invalid."""
    return strict(raw, normalise_entry, MAX_ENTRIES[key])


def _sources(raw: Any) -> Optional[tuple[str, ...]]:
    """*raw* as normalised addresses / networks, deduplicated; None when anything is invalid."""
    return strict(raw, normalise_source, MAX_SSH_ALLOW)


def from_entry(entry: Mapping[str, Any]) -> ShieldMode:
    """The mode as the ``blackbox`` config entry states it (defaults when absent), each stored list
    read entry by entry (``setting_lists.kept``): a bad entry is dropped alone and named in the
    mode's ``problems``, every good one stays in force (a duplicate is folded, never a reason to
    drop the list)."""
    section = saved_section(entry, SHIELD_ID) or {}   # there but unreadable: raised, never read as "off"
    problems: list[str] = []

    def read(key: str, reader: EntryReader, limit: int) -> Optional[tuple[str, ...]]:
        if section.get(key) is None:
            return None
        found = kept(section[key], reader, limit, f"shields.{SHIELD_ID}.{key}")
        problems.extend(found.problems)
        return found.values
    lists = tuple(supported_lists())
    mode = build(
        enabled=section.get("enabled") is True,
        protections=read(OPT_PROTECTIONS, _choice_reader(PROTECTIONS), len(PROTECTIONS)),
        lists=read(OPT_LISTS, _choice_reader(lists), max(len(lists), 1)) or (),
        allow=read(OPT_ALLOW, normalise_entry, MAX_ENTRIES[OPT_ALLOW]) or (),
        block=read(OPT_BLOCK, normalise_entry, MAX_ENTRIES[OPT_BLOCK]) or (),
        agent_hosts=read(OPT_AGENT_HOSTS, normalise_entry, MAX_ENTRIES[OPT_AGENT_HOSTS]),
        ssh_allow=read(OPT_SSH_ALLOW, normalise_source, MAX_SSH_ALLOW) or (),
    )
    return replace(mode, problems=tuple(problems)) if problems else mode


def current() -> ShieldMode:
    """The mode in force now, read from the Hermes config like every other setting."""
    from ...kernel.config import shield_entry   # plugins.entries.blackbox, once per shields snapshot
    from ..modes import guarded   # a corrupt section keeps the last good mode (or the protective default), never "off"
    return guarded(SHIELD_ID, lambda: from_entry(shield_entry()))


def validate(payload: Mapping[str, Any]) -> tuple[str, dict[str, Any], list[str]]:
    """``("network", section, errors)`` for ``payload["shields"]["network"]``.

    Anything invalid is refused with a sentence and nothing is stored. A section that changes
    anything is written COMPLETE (fields the payload leaves out keep their current value).
    """
    shields = payload.get("shields")
    raw = shields.get(SHIELD_ID) if isinstance(shields, Mapping) else None
    if raw is None or raw == {}:
        return SHIELD_ID, {}, []
    if not isinstance(raw, Mapping):
        return SHIELD_ID, {}, ["shields.network-shield must be an object"]
    updates: dict[str, Any] = {}
    errors: list[str] = []
    if "enabled" in raw:
        if isinstance(raw["enabled"], bool):
            updates["enabled"] = raw["enabled"]
        else:
            errors.append("shields.network-shield.enabled must be true or false")
    for key, allowed in ((OPT_PROTECTIONS, PROTECTIONS), (OPT_LISTS, tuple(supported_lists()))):
        if key in raw:
            chosen = _choices(raw[key], allowed)
            if chosen is None:
                errors.append(f"shields.network-shield.{key} must be a list of: {', '.join(allowed) or '(none available)'}")
            else:
                updates[key] = list(chosen)
    for key, cap in MAX_ENTRIES.items():
        if key in raw:
            entries = _entries(raw[key], key)
            if entries is None:
                errors.append(f"shields.network-shield.{key} must be a list of up to {cap} domains or IP addresses")
            else:
                updates[key] = list(entries)
    if OPT_SSH_ALLOW in raw:
        sources = _sources(raw[OPT_SSH_ALLOW])
        if sources is None:
            errors.append(f"shields.network-shield.{OPT_SSH_ALLOW} must be a list of up to {MAX_SSH_ALLOW} "
                          "IP addresses or networks (like 192.168.1.0/24)")
        else:
            updates[OPT_SSH_ALLOW] = list(sources)
    errors += _stored_with(raw, updates)
    errors += [f"shields.network-shield.{key} is changed on the SSH access panel, not here" for key in SSH_ACCESS_KEYS if key in raw]
    if errors or not updates:
        return SHIELD_ID, {}, errors
    return SHIELD_ID, complete_section(updates), []


def _stored_with(raw: Mapping[str, Any], updates: dict[str, Any]) -> list[str]:
    """Puts in *updates* each list as it is to be written over the stored one; the refusals, each naming what to remove."""
    lists, errors = stored_lists(), []
    for key, rows in saved_lists(raw, {key: value for key, value in updates.items() if key != "enabled"}, lists.stored,
                                 current().options, lists.rules).items():
        if rows is None:
            errors.append(full(f"shields.network-shield.{key}", lists.rules[key].limit,
                               [entry for entry in lists.unreadable() if entry.option == key]))
        else:
            updates[key] = rows
    return errors


def stored_section() -> dict[str, Any]:
    """This shield's config section as saved ({} when absent)."""
    from ...kernel.config import shield_entry
    shields = shield_entry().get("shields")
    section = shields.get(SHIELD_ID) if isinstance(shields, Mapping) else None
    return dict(section) if isinstance(section, Mapping) else {}


def complete_section(updates: Mapping[str, Any]) -> dict[str, Any]:
    """The whole section to write for *updates*: every option as it is stored (SSH access's own keys
    too), or as it is in force when it never was, then *updates* (a section is always written complete)."""
    now = current()
    return {"enabled": now.enabled, **{key: list(option(now, key)) for key in now.options}, **stored_section(), **updates}


_HOST = "a domain or IP address"


def stored_lists() -> StoredLists:
    """Each list option as stored, with how it is stored (``setting_lists.saved_lists``)."""
    host, source = (lambda limit, opens=False: ListRule(normalise_entry, limit, opens=opens, what=_HOST)), "an IP address or network"
    return StoredLists(stored_section(), {
        OPT_PROTECTIONS: ListRule(_choice_reader(PROTECTIONS), EVERY_CHOICE, what="a protection Network Shield has"),
        OPT_LISTS: ListRule(_choice_reader(supported_lists()), EVERY_CHOICE, what="a list Network Shield has"),
        OPT_BLOCK: host(MAX_ENTRIES[OPT_BLOCK]), OPT_ALLOW: host(MAX_ENTRIES[OPT_ALLOW], True),
        OPT_AGENT_HOSTS: host(MAX_ENTRIES[OPT_AGENT_HOSTS], True),
        OPT_SSH_ALLOW: ListRule(normalise_source, MAX_SSH_ALLOW, opens=True, what=source)})


#: What the lockdown and the block list check, in the person's words: the ONE wording the shield's card, its Settings
#: and its capabilities use. WHY the limit is always said beside it: both read the tool call, never the traffic.
LOCKDOWN_CHECKS = "in Block mode, refuses an AI agent's tool call that names a host you haven't allowed"
BLOCK_LIST_CHECKS = "in Block mode, refuses an AI agent's tool call that names a host you block"
CHECK_LIMIT = ("It does not stop a script or program that builds the address itself, or reads the site's name from somewhere "
               "else, such as a file.")
#: The Settings label of ``agent_hosts``; a finding's advice names the setting by it.
AGENT_HOSTS_LABEL = "Hosts an AI agent's tool call may name under lockdown"

#: The engage switch's help, as Trader Shield's (Settings draws a shield's first field as its switch;
#: every other field is greyed out while it is off).
ENGAGE_HELP = ("Checks the hosts an AI agent's tool call names: in Block mode, a call that names one you block, or, under "
               f"agent lockdown, one you haven't allowed, is refused. {CHECK_LIMIT} "
               "With the system protection helper it also refuses the verified threat graph's malicious addresses "
               "for every app and its malicious domains for apps that use this machine's DNS settings, "
               "cuts malicious connections and locks SSH. Off stops all of it.")


def fields() -> list[SettingField]:
    """What Settings draws for Network Shield: the engage switch first, as every shield."""
    return [
        SettingField("enabled", "toggle", "Engage Network Shield", ENGAGE_HELP),
        SettingField(OPT_PROTECTIONS, "multi-pick", "Protections",
                     f"Agent lockdown: {LOCKDOWN_CHECKS}. {CHECK_LIMIT} DNS Shield, the Threat Firewall, "
                     "cutting connections and SSH lockdown need the system protection helper.",
                     options=tuple(SettingOption(p, PROTECTION_NAMES[p], NEEDS_HELPER if needs_helper(p) else "supported")
                                   for p in PROTECTIONS)),
        SettingField(OPT_LISTS, "multi-pick", "Also block (public lists)",
                     "Ads, trackers and malware from public lists, on top of the verified threat graph.",
                     options=tuple(SettingOption(pack.id, pack.name, pack.status) for pack in _packs)),
        SettingField(OPT_ALLOW, "lines", "Always allow", "One domain or IP address per line.", pattern=ENTRY_PATTERN),
        SettingField(OPT_BLOCK, "lines", "Always block",
                     f"One domain or IP address per line. Your block list: {BLOCK_LIST_CHECKS}. {CHECK_LIMIT} "
                     "DNS Shield, while on, also refuses the names for every program that uses this machine's DNS "
                     "settings; the Threat Firewall, while on, the addresses.", pattern=ENTRY_PATTERN),
        SettingField(OPT_AGENT_HOSTS, "lines", AGENT_HOSTS_LABEL,
                     f"One per line; each includes its subdomains. Agent lockdown: {LOCKDOWN_CHECKS}. {CHECK_LIMIT}", pattern=ENTRY_PATTERN),
        SettingField(OPT_SSH_ALLOW, "lines", "Who may SSH in under SSH lockdown",
                     "One IP address or network (like 192.168.1.0/24) per line. Everyone else is refused; "
                     "an empty list means nobody may SSH in.", pattern=SOURCE_PATTERN),
    ]
