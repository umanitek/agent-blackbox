"""Protecting Hermes agents: discover homes, enable/disable Blackbox in each.

A Hermes home is protected when the plugin is copied into its
``plugins/blackbox/`` and ``blackbox`` is in ``plugins.enabled`` of its
``config.yaml``. Idempotent; fails open per home.
"""

from __future__ import annotations
from . import declined, serial

import logging
import shutil
from pathlib import Path
from typing import Any, Optional
from ..kernel import constants
from . import plugin_copy
from .report import AttachReport
from ..kernel import yaml_files
from ..kernel.config import SETTINGS_BACK, put_back_lost_settings
from ..kernel.protection_stop import command_only

logger = logging.getLogger(__name__)



def discover_hermes_homes(*, include_managed: bool = False) -> list[Path]:
    """Return every local Hermes home directory to protect.

    Blackbox's own chat profile (:func:`is_managed_blackbox_chat_profile`) is left out — it is
    not an agent to defend — unless *include_managed* (uninstall: Blackbox must leave it too).

    The resolved default home (``$HERMES_HOME``, else the platform default) even before it exists,
    then, only when they exist, each Hermes root (:func:`_hermes_roots`: the active home's root and
    the platform default) and every live profile under its ``profiles/``; de-duplicated, in order.
    WHY only existing ones: a missing home is not an agent — listing it made "protect every agent"
    create ~/.hermes on a Mac without Hermes. A profile Hermes deleted (its tombstone in
    ``profiles/.deleted/``) and dot-folders such as that tombstone folder are never listed.
    """
    homes: list[Path] = []

    def _add(path: Optional[Path]) -> None:
        if path is None:
            return
        try:
            resolved = path.expanduser()
        except Exception:
            return
        if resolved not in homes:
            homes.append(resolved)

    # The canonical default (honours profile switching / $HERMES_HOME).
    try:
        _add(constants.hermes_home())
    except Exception:  # pragma: no cover - defensive
        pass

    for root in _hermes_roots():
        if not root.is_dir():
            continue
        _add(root)
        profiles_dir = root / "profiles"
        try:
            children = sorted(profiles_dir.iterdir()) if profiles_dir.is_dir() else []
        except OSError:
            children = []
        for child in children:
            if (child.is_dir() and not child.name.startswith(".") and not _profile_deleted(child)
                    and (include_managed or not is_managed_blackbox_chat_profile(child))):
                _add(child)
    return homes


def _hermes_roots() -> list[Path]:
    """The Hermes roots on this machine, as Hermes itself resolves them: the active home's root
    (``constants.hermes_root``: a custom or Docker root's ``<root>/profiles/<name>`` → ``<root>``)
    and the platform default (``~/.hermes`` with ``HERMES_DATA_DIR_SUFFIX``, ``%LOCALAPPDATA%/hermes``
    on Windows). WHY not ``Path.home() / ".hermes"``: that missed every other layout (CLAUDE.md:
    never hardcode ``~/.hermes``)."""
    roots = [constants.hermes_root()]
    try:
        from hermes_constants import get_default_hermes_root

        roots.append(Path(get_default_hermes_root(home="")))   # "": no explicit home -> the platform default
    except (ImportError, AttributeError, OSError, ValueError, TypeError):   # an older Hermes: the active root is what we know
        pass
    return roots


def _profile_deleted(profile_home: Path) -> bool:
    """Whether Hermes deleted this named profile (``hermes_constants.named_profile_is_deleted``)."""
    try:
        from hermes_constants import named_profile_is_deleted
    except ImportError:   # an older Hermes without tombstones
        return False
    try:
        return bool(named_profile_is_deleted(profile_home))
    except OSError:
        return False


def is_managed_blackbox_chat_profile(path: Path) -> bool:
    """Return True for the internal Blackbox control chat profile.

    The dashboard's attach/connected-agent surfaces list protected workloads.
    The managed ``agent-blackbox`` profile (``blackbox`` on older installs) is the operator/control profile launched by
    ``hermes blackbox chat``; showing it as a defended agent is misleading.
    """
    try:
        resolved = path.expanduser()
        names = (constants.BLACKBOX_CHAT_PROFILE, constants.LEGACY_BLACKBOX_CHAT_PROFILE)
        if resolved.name not in names or resolved.parent.name != "profiles":
            return False
        soul = resolved / "SOUL.md"
        return soul.exists() and constants.BLACKBOX_CHAT_SOUL_MARKER in soul.read_text(encoding="utf-8-sig")
    except Exception:
        return False


def enabled_list_has(data: dict[str, Any], name: str) -> bool:
    plugins = data.get("plugins")
    if not isinstance(plugins, dict):
        return False
    enabled = plugins.get("enabled")
    return isinstance(enabled, list) and name in enabled


def loads_blackbox(data: dict[str, Any]) -> bool:
    """Whether Hermes, reading the config *data*, loads Blackbox: ``plugins.enabled`` names it and ``plugins.disabled``,
    which wins in Hermes, does not."""
    plugins = data.get("plugins")
    disabled = plugins.get("disabled") if isinstance(plugins, dict) else None
    return enabled_list_has(data, "blackbox") and not (isinstance(disabled, list) and "blackbox" in disabled)


# ---------------------------------------------------------------------------
# Hermes attach / detach
# ---------------------------------------------------------------------------


def is_on(home: Path, data: dict[str, Any]) -> bool:
    """Whether Blackbox's hooks run in the Hermes *home* whose parsed config.yaml is *data*: loaded there, and not
    detached (a detached home keeps the plugin enabled for the ``blackbox`` command alone, BB-244)."""
    return loads_blackbox(data) and not command_only.holds(home)


def _enable_in(data: dict[str, Any]) -> None:
    """Add ``blackbox`` to *data*'s ``plugins.enabled`` (a parsed config.yaml), creating the
    section or list where it is missing or not of the right kind; every other key is kept."""
    plugins = data.setdefault("plugins", {})
    if not isinstance(plugins, dict):
        plugins = {}
        data["plugins"] = plugins
    enabled = plugins.get("enabled")
    if not isinstance(enabled, list):
        enabled = []
        plugins["enabled"] = enabled
    if "blackbox" not in enabled:
        enabled.append("blackbox")
    disabled = plugins.get("disabled")
    if isinstance(disabled, list) and "blackbox" in disabled:   # an uninstall that kept a bundling Hermes (KI-610)
        plugins["disabled"] = [name for name in disabled if name != "blackbox"]


@yaml_files.edits_config
def _switch_on(home: Path, data: dict[str, Any]) -> AttachReport:
    """:func:`attach_hermes`'s writes. *data*: the home's config.yaml. What its report then says beside."""
    settings = put_back_lost_settings(home / "config.yaml", data)
    _enable_in(data)
    yaml_files.dump_yaml(home / "config.yaml", data)
    command_only.forget(home)
    return {"settings": settings} if settings else {}


@yaml_files.edits_config
def restore_settings(config: Path) -> bool:
    """Write Blackbox's settings kept last back into *config*, a Hermes config.yaml that lost them; whether it did (False:
    nothing was lost, or no copy is kept). The line that loads Blackbox is the caller's. Raises ``ValueError`` or ``OSError``
    when the file can not be read or written."""
    data = yaml_files.load_for_edit(config)
    if put_back_lost_settings(config, data) != SETTINGS_BACK:
        return False
    yaml_files.dump_yaml(config, data)
    return True


@serial.serialized
@yaml_files.edits_config
def keep_command(home: Path) -> None:
    """Load the plugin again in a *home* kept for the ``blackbox`` command alone, when its settings stopped naming it: the
    dashboard starts through that command (BB-379). Blackbox's hooks stay off there; any other home is left alone."""
    if not command_only.holds(home):
        return
    data = yaml_files.load_for_edit(home / "config.yaml")
    if not loads_blackbox(data):
        _enable_in(data)
        yaml_files.dump_yaml(home / "config.yaml", data)


@serial.serialized
@declined.remembers("hermes", switched_off=False)
@yaml_files.edits_config
def attach_hermes(home: Path, *, dry_run: bool = False) -> AttachReport:
    """Enable Blackbox in a single Hermes *home*.

    Copies the plugin into ``<home>/plugins/blackbox/`` (only when missing or made from
    other content than the source holds now) and adds ``blackbox`` to ``plugins.enabled`` in
    ``<home>/config.yaml`` idempotently, preserving every other key. Returns a
    per-target report dict; fails open (``ok=False`` + ``error`` on failure).
    """
    home = home.expanduser()
    report: AttachReport = {
        "target": str(home),
        "kind": "hermes",
        "ok": False,
        "protected": False,
        "copied": False,
        "enabled": False,
        "already": False,
        "dry_run": dry_run,
    }
    try:
        src = plugin_copy._plugin_source_dir()
        dest = home / "plugins" / "blackbox"
        # Don't copy a home onto itself (e.g. running from inside a home).
        same_tree = src == dest or src == dest.resolve() if dest.exists() else False
        needs = (not same_tree) and plugin_copy._needs_copy(dest)
        files_ready = same_tree or not needs
        if needs and not dry_run:
            plugin_copy.copy_plugin_tree(src, dest)
        report["copied"] = needs

        config_path = home / "config.yaml"
        data = yaml_files.load_for_edit(config_path)   # unreadable: reported below, never rewritten
        config_enabled = is_on(home, data)
        if config_enabled and files_ready:
            report["already"] = True
        elif not config_enabled:
            if not dry_run:
                report.update(_switch_on(home, data))
            report["enabled"] = True
        # A dry-run reports the protection that exists now, not the state an attach *could* create
        # (dashboard cards stay honest when config says enabled but the files are missing or stale).
        report["protected"] = (config_enabled and files_ready) if dry_run else True
        report["changed"] = not dry_run and bool(report["copied"] or report["enabled"])   # what auto-attach audits
        report["ok"] = True
    except Exception as exc:  # fail open per target
        logger.debug("blackbox.attach: attach_hermes(%s) failed: %s", home, exc)
        report["error"] = str(exc)
    return report


#: What a refresh says of a home that has no copy: refreshing never adds Blackbox to an agent.
NOT_INSTALLED_THERE = "Blackbox is not installed in this Hermes home (use: blackbox attach <home>)"
#: What a refresh says when the copy still differs from the source after the swap.
COPY_DOES_NOT_MATCH = "the plugin copy does not match the source after the refresh"


@serial.serialized
def refresh_hermes(home: Path) -> AttachReport:
    """Bring the plugin copy an attached Hermes *home* already has in line with the source this
    code runs from — what an updater calls after it replaced the engine, so the agent's home never
    keeps the old code. Both trees are READ (content, never file dates); the copy is replaced by
    the same build-aside-and-swap as an attach when they differ, then read again.

    The report: ``source`` (the folder copied from), ``copied`` (the copy was replaced),
    ``matches`` (the copy on disk now equals the source) and ``ok`` = ``matches``; otherwise
    ``error``. A home without a copy is an error and stays without one; ``plugins.enabled`` is
    never touched."""
    home = home.expanduser()
    report: AttachReport = {"target": str(home), "kind": "hermes", "ok": False, "copied": False, "matches": False}
    try:
        src = plugin_copy._plugin_source_dir()
        dest = home / "plugins" / "blackbox"
        report["source"] = str(src)
        if not (dest / "__init__.py").exists():
            report["error"] = NOT_INSTALLED_THERE
            return report
        if dest.resolve() != src:   # a home that runs the source itself has nothing to refresh
            wanted = plugin_copy.source_fingerprint(src, certain=True)
            if plugin_copy.installed_fingerprint(dest) != wanted:
                plugin_copy.copy_plugin_tree(src, dest)
                report["copied"] = True
                if plugin_copy.installed_fingerprint(dest) != wanted:
                    report["error"] = COPY_DOES_NOT_MATCH
                    return report
        report["matches"] = report["ok"] = True
    except OSError as exc:   # a tree that could not be read or swapped: the caller reads the report and retries
        logger.warning("blackbox.attach: refresh_hermes(%s) failed: %s", home, exc, exc_info=True)
        report["error"] = str(exc)
    return report


def forget_update_record(data: dict[str, Any]) -> bool:
    """Drop ``blackbox`` from *data*'s ``plugins.disabled_by_update`` (a parsed config.yaml); True when
    it was there. Hermes keeps that record for a plugin an update had to turn off and turns the plugin
    back on once it fits: after the person switched Blackbox off, a later update must not."""
    plugins = data.get("plugins")
    record = plugins.get("disabled_by_update") if isinstance(plugins, dict) else None
    if not isinstance(record, dict) or "blackbox" not in record:
        return False
    del record["blackbox"]
    if not record:
        del plugins["disabled_by_update"]
    return True


@yaml_files.edits_config
def _switch_off(home: Path, data: dict[str, Any], dest: Path, *, recorded: bool, remove_command: bool) -> None:
    """:func:`detach_hermes`'s writes. *data*: the home's config.yaml, *recorded*: an update's record was taken out of it."""
    enabled = enabled_list_has(data, "blackbox")
    if enabled and not remove_command:
        if dest.exists() and dest.resolve() != plugin_copy._plugin_source_dir() and plugin_copy._needs_copy(dest):
            plugin_copy.copy_plugin_tree(plugin_copy._plugin_source_dir(), dest)
        command_only.keep(home)
    elif enabled:
        data["plugins"]["enabled"] = [name for name in data["plugins"]["enabled"] if name != "blackbox"]
    if recorded or (enabled and remove_command):
        yaml_files.dump_yaml(home / "config.yaml", data)
    if remove_command:
        command_only.forget(home)


@serial.serialized
@declined.remembers("hermes", switched_off=True)
@yaml_files.edits_config
def detach_hermes(home: Path, *, remove_files: bool = False, dry_run: bool = False,
                  remove_command: bool = False) -> AttachReport:
    """Switch Blackbox off in a single Hermes *home* (idempotent): none of its hooks run there any more.

    The plugin stays enabled for its ``blackbox`` command alone (``command_only``; its copy there is brought up to date
    first, as an older one would still hook). *remove_files* deletes ``<home>/plugins/blackbox/`` and the entry in
    ``plugins.enabled`` too, except in the home this process runs in, whose command would go with them;
    *remove_command* (uninstall) takes the entry out everywhere. Fails open.
    """
    home = home.expanduser()
    remove_files = remove_files and (remove_command or declined.same_path(home) != declined.same_path(constants.hermes_home()))
    remove_command = remove_command or remove_files
    report: AttachReport = {
        "target": str(home),
        "kind": "hermes",
        "ok": False,
        "disabled": False,
        "removed": False,
        "already": False,
        "dry_run": dry_run,
    }
    try:
        config_path = home / "config.yaml"
        data = yaml_files.load_yaml(config_path)
        recorded = forget_update_record(data)
        dest = home / "plugins" / "blackbox"
        report["disabled"] = is_on(home, data) or recorded
        report["already"] = not report["disabled"]
        if not dry_run:
            _switch_off(home, data, dest, recorded=recorded, remove_command=remove_command)
        if remove_files and dest.exists():
            if not dry_run:
                shutil.rmtree(dest)
            report["removed"] = True
        report["ok"] = True
    except Exception as exc:
        logger.debug("blackbox.attach: detach_hermes(%s) failed: %s", home, exc)
        report["error"] = str(exc)
    return report
