"""Shields — named, opt-in protection packs; this is the registry and the only public entry.

**Registry over Strategies.** Each registered :class:`~.contract.Shield` is a record of
plain callables (composition, no base class); the functions here fan a call out to
every shield and apply the rules no shield may opt out of:

* ``snapshot()`` reads every shield's mode ONCE; the hooks take one snapshot per call and hand it
  to ``check`` and ``allows``. A mode is read only by the shield's own ``mode()``.
* ``check()`` runs every ENABLED shield's ``detect`` and marks each finding
  ``source="secret"`` (local only: the community gate refuses that source); a finding
  whose ``fields["pack"]`` names no pack of its shield is dropped, and a shield whose
  ``detect`` raises contributes nothing (fail-open, WARNING each).
* ``allows()`` is the gate: a finding no shield claims is always allowed; a claimed
  one only while that shield is enabled and its ``allows`` agrees. A shield whose
  ``claims`` or ``allows`` raises is read as "claims and refuses" — opt-in
  protection fails toward OFF.

Packs and browser roots are loaded once — the plugin's own shields' at import, an add-on's
changes on the registry's first use — never on the hot path, and loading never raises: a broken pack is ``unavailable`` with its reason, the rest
load. That first use also finds any add-on installed beside the plugin (:mod:`.extensions`, the
extension point every add-on registers through): its own shields join the registry
and its extensions are applied to the shields they extend.

Usage::

    active = shields.snapshot()
    findings = detection.detect_all(...) + shields.check(tool, args, active)
    kept = [f for f in findings if shields.allows(f.to_dict(), active)]
"""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from ..detection import Finding, run_call_check
from ..kernel.config import one_entry_read
from ..kernel.settings import SettingsValidator
from . import extensions, files, network, trader
from .change_words import describe_change, protection_name, shield_name
from .contract import (
    BrowserRoot,
    Capability,
    Pack,
    Shield, ShieldAlert,
    ShieldEvent, event_id,
    ShieldMode,
    ShieldsSnapshot,
    ShieldStatus,
)
from .extensions import Registrar, ShieldExtension, V1Addition
from .v1_additions import RESERVED_PARAM as V1_ADDITION_PARAM   # the query name the v1 route reads (which addition)
from .files.mode import one_resolution
from .alerting import alerts
from .json_records import JsonValue
from .modes import mode_of as _mode_of
from .local_only import local_only as _local_only
from .network.lockdown import hosts_in   # the hosts a call names, as Network Shield reads them (watch rules)
from .packs import TABLE_MAX_BYTES, ShieldData, load_shield_data, read_json_file
from .self_test import SELF_TESTS, SelfTest
from .setting_lists import removals
from .shield_api import MAX_WRITE_BYTES as API_MAX_WRITE_BYTES, NAME_PATTERN as API_NAME_PATTERN
from .shield_api import AssistantAnswer, GraphReading, InstanceRef, Peer, RawAnswer, RunningAgent, ShieldApi, ShieldApiError, ShieldContext

logger = logging.getLogger(__name__)

from . import front, helper_link   # the engine's front (engine SDK I1; it reads call_api, below, at call time); the helper's proofs (v1 plan reads)
from .front import answer_permission, freeze_status, permission_requests, permissions_view, request_permission, set_permission, ssh_status
from .files.front import card_view, card_write, file_changes, file_refusals, held_back_asks, open_in_sandbox, protect_item, protected_items, sandbox_view, unprotect_item

__all__ = ["AGENT_PERMISSIONS", "AGENT_SANDBOX", "ALWAYS_ON", "API_MAX_WRITE_BYTES", "API_NAME_PATTERN", "ASK_ALLOWED", "ASK_WAITING",
    "PACKAGE_INSTALLS", "V1_ADDITION_PARAM", "AssistantAnswer", "BrowserRoot", "Capability", "GraphReading", "HookPermissions", "InstanceRef", "Pack", "Peer", "RawAnswer", "Registrar",
    "RunningAgent", "SelfTest", "Shield", "ShieldAlert", "ShieldApi", "ShieldApiError", "ShieldContext", "ShieldEvent", "ShieldExtension",
    "ShieldMode", "ShieldStatus", "ShieldsSnapshot", "V1Addition", "addon_routes", "agent_sandbox_weakening", "alerts", "all_shields", "allow_lists", "allows", "answer_permission",
    "apply_sandbox_default", "ask_once", "attack_table", "browser_roots", "call_api", "card_view", "card_write", "check", "check_agent_session", "describe_change",
    "enter_hermes_process", "event_id", "events", "file_changes", "file_refusals", "folder_rule_on", "freeze_status", "front", "get", "guard_path_block", "held_back_asks", "helper_link", "hook_permissions", "hosts_in", "judge_git_config_with", "loaded_packs",
    "one_resolution", "open_in_sandbox", "pack_logo", "package_installs_weakening", "permission_refused", "permission_requests", "permission_retry_route", "permissions_view", "prompt_findings", "protect_item", "protected_items",
    "protection_name", "reload_registry", "removals", "remove_sandbox_placeholders", "request_permission", "run_hides_socket", "sandbox_new_agents", "sandbox_view", "sandboxed_agents", "self_tests",
    "session_refusal", "set_permission", "settings_validators", "settings_view", "shield_name", "snapshot", "ssh_status", "statuses", "sync_sandbox", "unlocked", "unprotect_item", "v1_additions", "write_weakening"]

#: File Shield's sandbox for the Hermes agent's own shells, at each Hermes session start (fail-open).
enter_hermes_process = files.sandbox.enter_hermes_session
#: Uninstall: the agent sandbox's still-empty startup placeholders taken back (Linux; KI-677).
remove_sandbox_placeholders, judge_git_config_with = files.sandbox.remove_placeholders, network.monitor.system_report.judge_git_config_with   # + the helper's git-config events' judge (the composer's)
def sandboxed_agents() -> frozenset[str]:
    """The agents File Shield's sandbox starts now: a switch of its own, beside each agent's hooks."""
    return frozenset(files.sandbox.chosen(files.mode.current()))


#: File Shield's agent sandbox by default, on install, upgrade and attach (gated: ``sandbox.defaults``), and for agents installed since; and its
#: profiles, canary and launchers rendered again from the current settings (``blackbox attach``: a config edit
#: otherwise left a stale profile until something else re-rendered it).
apply_sandbox_default, sandbox_new_agents, sync_sandbox = files.sandbox.defaults.apply, files.sandbox.defaults.apply_to_new, files.sandbox.sync
#: ``agent_packages``: Homebrew installs Blackbox makes for sandboxed agents; loosening it waits (approvals).
PACKAGE_INSTALLS, package_installs_weakening = files.sandbox.packages.SECTION, files.sandbox.packages.setting_weakening
#: ``agent_sandbox``: the sandbox permissions per agent and project; loosening them waits (approvals).
AGENT_SANDBOX, agent_sandbox_weakening = files.sandbox.permissions.SECTION, files.sandbox.permissions.section_weakening
#: The person's HOOK-route permissions for one agent in one folder (``startup-items``, ``shell-startup``,
#: ``root-writes``, ``unnamed-publisher``, ``vulnerable-packages``): the guard reads them once per tool
#: call to decide the findings they name. Never raises; unreadable blocks (``HookPermissions.unreadable``).
hook_permissions, HookPermissions = files.sandbox.permissions.hook_permissions, files.sandbox.permissions.HookPermissions
#: Ask the person once about *what* under a permission on "ask" (``broker_decision``): ``ALLOWED`` (a
#: grant, spent), ``WAITING`` (asked: try again) or ``REFUSED``. Requests live in the dashboard process.
ask_once, ASK_ALLOWED, ASK_WAITING = files.sandbox.permissions.broker_decision, files.sandbox.permissions.ALLOWED, files.sandbox.permissions.WAITING
#: Every agent permission, each explaining itself (``unlocks`` / ``when_blocked`` / ``cost``, its strict
#: default), and the self-protection rules no setting relaxes: the Docs page lists them from here.
AGENT_PERMISSIONS = files.sandbox.permissions.catalogue.PERMISSIONS
ALWAYS_ON = files.sandbox.permissions.catalogue.ALWAYS_ON
#: A sandbox refusal an agent's hook saw: asks the person when the permission it means is on "ask"
#: (a refused signal: the stop broker, with the process it named); where the helper does not report
#: refusals (Linux), a refused write to Blackbox's or a startup place is counted as tamper (KI-693).
permission_refused = files.on_refusal
permission_retry_route = files.retry_route
folder_rule_on = files.folder_rules.rule_on   # which folder rule a sandbox refusal is, for its words
guard_path_block, check_agent_session, session_refusal = files.sandbox.guard_path_block, files.sandbox.session_check.check, files.sandbox.session_check.refusal   # DEC-265's guard
#: Whether the profile a sandboxed run started with hides an engine's socket (``<file>#<digest>``,
#: the socket path): how a refused Docker connect is recognised from outside the sandbox (KI-685).
run_hides_socket = files.sandbox.run_hides_socket

#: The plugin's own shields, in registration order. Registering one is one line here; an add-on's
#: shields and extensions join them on first use (:func:`_registry`).
_BASE: tuple[Shield, ...] = (trader.TRADER, network.NETWORK, files.FILES)
#: The plugin's own folder and package: where add-ons are looked for, and under which parent.
_PLUGIN_DIR = Path(__file__).resolve().parent.parent
_PLUGIN_PACKAGE = __name__.rpartition(".")[0]

#: The block threshold an attack table is tested at when it names none (Blackbox's default).
DEFAULT_TESTED_SEVERITY = "critical"


def _load_all(shields: Iterable[Shield]) -> dict[str, ShieldData]:
    """Each shield's packs and roots; a shield whose loading fails has none, with the reason."""
    loaded: dict[str, ShieldData] = {}
    for shield in shields:
        try:
            loaded[shield.id] = data = load_shield_data(shield)
            if shield.use_data is not None:   # the shield's own copy comes from this one read
                shield.use_data(data.packs, data.roots)
        except Exception as exc:   # loading never takes the registry (and with it the guard) down
            logger.warning("blackbox: shield %s data could not be loaded: %s", shield.id, exc)
            loaded[shield.id] = ShieldData(health=(f"shield data unavailable — {type(exc).__name__}",))
    return loaded


#: The plugin's own shields' data, loaded at import as always (their code relies on it from then
#: on: a shield's ``use_data`` hands it its packs); an add-on's changes load on first use.
_BASE_DATA: dict[str, ShieldData] = _load_all(_BASE)
_registry_lock = threading.Lock()
#: The assembled registry: shields, each one's data, and each one's pack ids (built once).
_built: dict[str, Any] = {}


def _registry() -> dict[str, Any]:
    """The registry, built on first use: add-ons found, shields assembled, their data loaded."""
    if _built:
        return _built
    with _registry_lock:
        if not _built:
            extensions.load(_PLUGIN_PACKAGE, _PLUGIN_DIR)
            shields = extensions.assemble(_BASE)
            unchanged = {id(shield) for shield in _BASE}
            data = {**{shield.id: _BASE_DATA[shield.id] for shield in shields if id(shield) in unchanged},
                    **_load_all(shield for shield in shields if id(shield) not in unchanged)}
            _built.update(shields=shields, data=data,
                          pack_ids={shield_id: frozenset(pack.id for pack in item.packs) for shield_id, item in data.items()})
    return _built


def reload_registry() -> None:
    """Forgets the assembled registry and the add-ons (tests; a changed add-on)."""
    with _registry_lock:
        _built.clear()
        extensions.reset()
        _BASE_DATA.update(_load_all(_BASE))   # each base shield's own data handed back to it


def all_shields() -> tuple[Shield, ...]:
    """Every registered shield, in registration order (the plugin's, then each add-on's)."""
    return _registry()["shields"]


def get(shield_id: str) -> Optional[Shield]:
    """The shield registered as *shield_id*, or None."""
    return next((shield for shield in all_shields() if shield.id == shield_id), None)


def addon_routes() -> list[Any]:
    """Each add-on's route registrar (``register_routes(app)``), for the dashboard."""
    _registry()
    return extensions.route_registrars()


def unlocked(shield_id: str) -> frozenset[str]:
    """The options of *shield_id* an installed add-on makes available."""
    _registry()
    return extensions.unlocked(shield_id)


def snapshot() -> ShieldsSnapshot:
    """Every shield paired with its mode, each read once — take one per hook call. The config is
    read once for all of them (``kernel.config.one_entry_read``), however many shields there are."""
    with one_entry_read():
        return ShieldsSnapshot(entries=tuple((shield, _mode_of(shield)) for shield in all_shields()))


def check(tool_name: str, args: Any, active: ShieldsSnapshot) -> list[Finding]:
    """Every enabled shield's own findings for this call, each marked local-only; a finding
    naming a pack its shield does not have is a detector fault and is dropped."""
    findings: list[Finding] = network.frozen_findings(tool_name)   # a frozen machine: every call, every mode
    for shield, mode in active.entries:
        if not mode.enabled:
            continue
        # one that raises contributes nothing; a call File Shield could not read is refused in every mode, as its findings are
        for finding in run_call_check(f"shield {shield.id}", lambda tool, call, s=shield, m=mode: s.detect(tool, call, m),
                                      tool_name, args, every_mode=shield.id == files.mode.SHIELD_ID):
            pack = finding.fields.get("pack")
            if pack is not None and pack not in _registry()["pack_ids"].get(shield.id, frozenset()):
                logger.warning("blackbox: shield %s finding %s names unknown pack %r; dropped",
                               shield.id, finding.identifier, pack)
                continue
            findings.append(_local_only(shield.id, finding))
    return findings


def prompt_findings(texts: Iterable[str], active: ShieldsSnapshot) -> list[Finding]:
    """Every enabled shield's flags for the prompts *texts* (``Shield.prompt_check``), each marked
    local-only; a check that raises contributes nothing (fail-open)."""
    findings: list[Finding] = []
    for shield, mode in active.entries:
        if not mode.enabled or shield.prompt_check is None:
            continue
        for text in texts:
            try:
                raised = shield.prompt_check(text, mode)
            except Exception:   # a broken check contributes nothing (fail-open); the traceback says why
                logger.warning("blackbox: shield %s prompt check failed", shield.id, exc_info=True)
                continue
            findings.extend(_local_only(shield.id, finding) for finding in raised)
    return findings


def allows(finding: Mapping[str, Any], active: ShieldsSnapshot) -> bool:
    """False when a shield claims *finding* and is off or refuses it; True otherwise."""
    for shield, mode in active.entries:
        try:
            if shield.claims(finding) and not (mode.enabled and shield.allows(finding, mode)):
                return False
        except Exception as exc:   # claims-and-refuses: opt-in protection fails toward OFF
            logger.warning("blackbox: shield %s gate failed: %s", shield.id, exc)
            return False
    return True


def self_tests() -> list[tuple[Shield, SelfTest]]:
    """Every shield's sandbox self-tests for this machine under its current mode, each with its
    shield (for the Playground); a builder that fails contributes nothing (fail-open)."""
    tests: list[tuple[Shield, SelfTest]] = []
    for shield, mode in snapshot().entries:
        builder = SELF_TESTS.builder(shield.id)
        try:
            tests.extend((shield, test) for test in (builder(mode) if builder else ()))
        except Exception:   # a broken builder lists nothing; the traceback says why
            logger.warning("blackbox: shield %s self-tests could not be built", shield.id, exc_info=True)
    return tests


def settings_validators() -> tuple[SettingsValidator, ...]:
    """One settings validator per shield, for ``kernel.settings.write_settings(validators=...)``."""
    return tuple(shield.validate for shield in all_shields())


def allow_lists() -> dict[str, frozenset[str]]:
    """``{shield id: its allow-list options}`` — adding to one of these turns protection down;
    on every other list option, removing an entry does (``approvals`` judges by this)."""
    return {shield.id: shield.allow_lists for shield in all_shields()}


def write_weakening(shield_id: str, name: str, body: Mapping[str, Any]) -> Optional[list[str]]:
    """Why ``POST /api/shields/<shield_id>/api/<name>`` with *body* would turn protection down
    (empty: it would not). None when that write has no judge — it never weakens anything. A
    judge that fails answers that the change could not be checked: it asks rather than applies."""
    shield = get(shield_id)
    judge = shield.api.weakening.get(name) if shield is not None and shield.api is not None else None
    if judge is None:
        return None
    try:
        return list(judge(body))
    except Exception:   # health: allow BLE001 -- an unreadable current state asks the person
        logger.warning("blackbox shields: weakening judge %s/%s failed", shield_id, name, exc_info=True)
        return [f"Change {shield.name} (Blackbox could not check whether it turns protection down)"]


def settings_view() -> dict[str, Any]:
    """``{shield id: {mode, fields, unreadable}}`` for the Settings page (the one view that shows personal options)."""
    return {shield.id: {"mode": _mode_of(shield).as_json(include_personal=True),
                        "fields": [item.as_json() for item in shield.settings_fields()], "unreadable": [entry.as_json() for entry in shield.lists().unreadable()]}
            for shield in all_shields()}


def statuses() -> list[ShieldStatus]:
    """Every shield's card, built from one snapshot."""
    return [shield.status(mode) for shield, mode in snapshot().entries]


def events(shield_id: str) -> list[ShieldEvent]:
    """The local events report of *shield_id* (empty for an unknown id)."""
    shield = get(shield_id)
    return shield.events() if shield is not None else []


def pack_logo(shield_id: str, pack_id: str) -> Optional[Path]:
    """The logo file of a usable pack, resolved through the registry only; None when it has none."""
    data = _registry()["data"].get(shield_id)
    pack = next((item for item in data.packs if item.id == pack_id), None) if data else None
    if pack is None or pack.status == "unavailable" or pack.logo is None:
        return None
    return pack.folder / pack.logo.file


def loaded_packs(shield_id: str) -> tuple[Pack, ...]:
    """Every pack *shield_id* loaded, in display order (unavailable ones included, with their
    reason); empty for an unknown id."""
    data = _registry()["data"].get(shield_id)
    return data.packs if data else ()


def browser_roots(shield_id: str) -> tuple[BrowserRoot, ...]:
    """Every browser folder rule *shield_id* loaded from its ``browsers.json``, in file order
    (a bad entry was dropped with a health reason); empty for an unknown id or a shield with none."""
    data = _registry()["data"].get(shield_id)
    return data.roots if data else ()


def attack_table(shield_id: str) -> Optional[dict[str, Any]]:
    """*shield_id*'s tested attack table as its page reads it; None for an unknown id.

    The rows, groups and evidence levels are the hand-written ``attacks.json``; what the
    table is tested ON is composed here from the registry, never typed:
    ``systems`` — every supported pack (``logo``: whether it ships one) then every
    capability — and ``tested_with``, the setup sentence the test suite runs under
    (every supported pack chosen, block mode at the table's ``tested_severity``).
    Raises :class:`~.packs.PackError` when the file breaks the shield-file rules.
    """
    shield = get(shield_id)
    if shield is None:
        return None
    table = read_json_file(shield.attacks, inside=shield.folder, max_bytes=TABLE_MAX_BYTES)
    supported = [pack for pack in loaded_packs(shield_id) if pack.status == "supported"]
    systems = [{"id": pack.id, "name": pack.name, "logo": pack.logo is not None} for pack in supported]
    systems += [{"id": item.id, "name": item.name, "note": item.note, "logo": False} for item in shield.capabilities]
    severity = table.get("tested_severity", DEFAULT_TESTED_SEVERITY)
    tested_with = f"{shield.name} on for {_spoken_list([pack.name for pack in supported])}, block mode, block at {severity}"
    return {**table, "systems": systems, "tested_with": tested_with}


def _spoken_list(names: list[str]) -> str:
    """*names* as a sentence lists them: "A", "A and B", "A, B and C" ("no pack" when empty)."""
    if len(names) < 2:
        return "".join(names) or "no pack"
    return ", ".join(names[:-1]) + " and " + names[-1]


def v1_additions(shield_id: str) -> list[tuple[str, V1Addition]]:
    """(add-on package, addition) for each typed v1 addition of *shield_id* that may be served (:mod:`.v1_additions`)."""
    shield = get(shield_id)
    return extensions.additions_of(shield) if shield is not None else []


def call_api(shield_id: str, method: str, name: str, context: ShieldContext, data: Any) -> JsonValue:
    """Runs endpoint *name* of shield *shield_id*'s own API (:mod:`.shield_api`): a ``GET``
    read with *data* as its query parameters, or a ``POST`` write with *data* as its body.

    Raises :class:`ShieldApiError` 404 for an unknown shield or endpoint (or the wrong method),
    and passes on the refusals the endpoint raises itself. Anything else an endpoint raises is
    a 500 here: a shield never takes the dashboard down.
    """
    shield = get(shield_id)
    api = shield.api if shield else None
    handlers = (api.reads if method == "GET" else api.writes if method == "POST" else {}) if api else {}
    handler = handlers.get(name)
    if handler is None:
        raise ShieldApiError(404, "unknown shield endpoint")
    try:
        return handler(context, data)
    except ShieldApiError:
        raise
    except Exception:   # health: allow BLE001 -- a broken shield endpoint answers 500, never breaks the dashboard
        logger.warning("blackbox shields: %s %s/%s failed", method, shield_id, name, exc_info=True)
        raise ShieldApiError(500, "the shield could not answer") from None
