"""Which local profile a log row belongs to (:func:`_workspace_key`: a path normalised for matching across logs)
and whether that profile is active, idle or quiet (:func:`_profile_activity_state`). Moved out of
``dashboard/server.py`` as is (engine SDK I3).
"""

from __future__ import annotations

import os
from typing import Any, Callable

from ... import attach


def _workspace_key(value: Any) -> str:
    """Normalize a local profile path for stable cross-log matching."""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return os.path.normcase(os.path.realpath(os.path.expanduser(text)))
    except Exception:
        return os.path.normcase(text)


def _keys_once() -> Callable[[Any], str]:
    """:func:`_workspace_key`, each folder worked out once for as long as the caller keeps the function: for one answer.

    WHY (BB-422): every open page asks for the agents every few seconds, and the logs hold tens of thousands of rows of a
    few folders. Resolving a folder reads the disk at each of its parts; done per row, it held the one processor the
    agents' hooks are answered on."""
    keys: dict[str, str] = {}

    def key_of(value: Any) -> str:
        text = str(value or "")
        if text not in keys:
            keys[text] = _workspace_key(text)
        return keys[text]

    return key_of


def _profile_activity_state(
    attach_rows: list[dict[str, Any]],
    audit_rows: list[dict[str, Any]],
    finding_rows: list[dict[str, Any]],
) -> dict[tuple[str, str], dict[str, Any]]:
    """Aggregate local activity and findings by framework *and* workspace.

    Older rows predate workspace attribution. They are assigned exactly once
    to the first (canonical/default) protected workspace for that framework,
    rather than copied onto every attached profile.
    """
    states: dict[tuple[str, str], dict[str, Any]] = {}
    canonical: dict[str, tuple[str, str]] = {}
    for row in attach_rows:
        if not row.get("target") or not attach.is_protected(row):
            continue
        framework = str(row.get("kind") or "").lower()
        workspace = _workspace_key(row.get("target"))
        if not framework or not workspace:
            continue
        key = (framework, workspace)
        states.setdefault(key, {"is_active": False, "findings": 0})
        canonical.setdefault(framework, key)

    folder_key = _keys_once()
    legacy_active: set[str] = set()
    legacy_findings: dict[str, int] = {}

    def _identity(row: dict[str, Any]) -> tuple[str, str]:
        detail = row.get("detail") if isinstance(row.get("detail"), dict) else {}
        finding = row.get("finding") if isinstance(row.get("finding"), dict) else {}
        framework = str(row.get("framework") or finding.get("framework") or "hermes").lower()
        workspace = folder_key(
            row.get("workspace") or finding.get("workspace") or detail.get("workspace")
        )
        return framework, workspace

    for row in audit_rows:
        framework, workspace = _identity(row)
        key = (framework, workspace)
        if workspace and key in states:
            states[key]["is_active"] = True
        elif not workspace and framework in canonical:
            legacy_active.add(framework)

    for row in finding_rows:
        framework, workspace = _identity(row)
        key = (framework, workspace)
        if workspace and key in states:
            states[key]["is_active"] = True
            states[key]["findings"] += 1
        elif not workspace and framework in canonical:
            legacy_active.add(framework)
            legacy_findings[framework] = legacy_findings.get(framework, 0) + 1

    for framework, key in canonical.items():
        if framework in legacy_active:
            states[key]["is_active"] = True
        states[key]["findings"] += legacy_findings.get(framework, 0)
    return states
