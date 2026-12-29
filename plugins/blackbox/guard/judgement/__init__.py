"""Every check one call goes through before it runs, in one list (read by ``guard.hooks._judge``).

Usage::

    raw_findings(cfg, rules, "terminal", {"command": "npm install x"}, shields.snapshot(), notes)
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Iterable, Optional

from ... import detection, killlist, shields, watch
from ...kernel import action_context, scan_windows, yaml_files
from ...kernel.config import BlackboxConfig, settings_could_not_tell, shield_entry
from .. import dependency_files

Check = Callable[[str, Any], Iterable[detection.Finding]]


def _kill_list_findings(rs: Any, tool_name: str, args: Any) -> list[detection.Finding]:
    """R14: the kill-list finding for this call, if any (a cached list that can not be read kills nothing)."""
    found = killlist.finding_for(killlist.KillList.from_cache(getattr(rs, "kill_list", None)), tool_name, args)
    return [found] if found is not None else []


def _unread_text(notes: list[str]) -> Callable[[str, Any], list[detection.Finding]]:
    def check(_tool: str, call: Any) -> list[detection.Finding]:
        notes.extend(scan_windows.unread_note(detection.injection_scan_text(call)))   # a text too long to read in full says so
        return []
    return check


def checks(cfg: BlackboxConfig, rs: Any, notes: list[str]) -> list[tuple[str, Check, bool, str]]:
    """The guard's own checks on one call, after the detectors and the shields: (label, check, refused in every mode
    when it can not read the call, the plain command that tells whether it works)."""
    plain, lookup = detection.PLAIN_COMMAND, detection.PLAIN_LOOKUP
    return [
        ("unread text", _unread_text(notes), False, plain),
        ("detect_custom_fileaccess", lambda tool, call: detection.detect_custom_fileaccess(tool, call, cfg.protected_paths), True, plain),
        # KI-473: an agent never switches its guard off.
        ("detect_guard_tamper", lambda tool, call: detection.detect_guard_tamper(tool, call, cfg), True, plain),
        # Nor switches any agent's hooks off, its own or another's, user-level or in a project (R8, High).
        ("detect_hook_switch_off", lambda tool, call: detection.detect_hook_switch_off(tool, call), True, plain),
        # Nothing an agent leaves may start by itself later, outside its checks (the sandbox's own list).
        ("detect_persistence_write", lambda tool, call: detection.detect_persistence_write(tool, call), True, plain),
        # An agent's sudo write to the machine's own folders: refused in Block mode (the Linux sudo policy).
        ("detect_privileged_write", lambda tool, call: detection.detect_privileged_write(tool, call), False, plain),
        # An agent asking for root is made visible (a flag, never a refusal: D7 leaves sudo alone).
        ("detect_elevation", lambda tool, call: detection.detect_elevation(tool, call), False, plain),
        # R14: curator-signed DISABLE / WARN, last-good list.
        ("kill_list", lambda tool, call: _kill_list_findings(rs, tool, call), False, lookup),
        ("watch", lambda tool, call: watch.check(tool, call, agent=action_context.acting_agent()), False, lookup),   # flag first, then block
        # KI-595: the manifests and lockfiles an install installs from, and packages a write adds to them.
        ("dependency_files", lambda tool, call: dependency_files.before_call(cfg, rs, tool, call, notes), False, lookup),
    ]


def _without_settings(tool_name: str) -> list[detection.Finding]:
    """The refusal of a call while the person's settings can not be read and none read before stand in: what they
    protected is not known (``kernel.config.settings_could_not_tell``)."""
    entry = shield_entry()
    if not settings_could_not_tell(entry):
        return []
    advice = "Try again in a moment. If it stays, the settings file (config.yaml) is empty or has a mistake in it: put it right."
    if getattr(entry, "reason", "") == yaml_files.NO_LIBRARY:
        advice = f"{yaml_files.NO_LIBRARY[0].upper()}{yaml_files.NO_LIBRARY[1:]}. {yaml_files.NO_LIBRARY_ADVICE}"
    return [replace(detection.unread_finding(tool_name, ["Blackbox's settings"], every_mode=True),
                    title="Blackbox could not read its settings, so this action was not checked",
                    advice=advice)]


def raw_findings(cfg: BlackboxConfig, rs: Any, tool_name: str, args: Any,
                 active: shields.ShieldsSnapshot, notes: Optional[list[str]] = None) -> list[detection.Finding]:
    """All raw findings for one call. A check that raises never ends the others, and the call is then held as not read
    (``detection.run_call_check``). What could not be checked is added to *notes* (None: not kept)."""
    raw = [*_without_settings(tool_name), *detection.detect_all(tool_name, args, rs, discover=cfg.discover)]
    raw += shields.check(tool_name, args, active)
    for label, check, every_mode, plain in checks(cfg, rs, [] if notes is None else notes):
        raw += detection.run_call_check(label, check, tool_name, args, every_mode=every_mode, plain=plain)
    return raw


__all__ = ["checks", "raw_findings"]
