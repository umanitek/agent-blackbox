"""The protection settings the companion app's Settings screen reads and changes through v1 beyond the mode, the block
severity and the notifications (``engine.configuration`` holds those): each detection category's policy and its
screen name, the protected file paths (with the defaults a reset restores, read only), the two lookups (``discover``,
``osv_lookup``) and community sharing's own options (``community_sandbox``, ``report_min_severity``; sharing itself is
never one, DEC-275) with, read only, whether sharing is on (``sharing_on``).

Every value is read from the dashboard's own settings view (``kernel.settings.read_settings``, what
``GET /api/settings`` serves), and every change is a part of the same ``/api/settings`` payload the dashboard's Save
sends, so the kernel's validators check it and ``approvals.weakening`` judges it — never a second copy of either.
Turning a category off or raising the severity it flags from waits for the person (the judge's ``_categories``), and
so does a protected-paths list that drops any saved entry (it REPLACES the list: there is no partial edit, so what it
removes is exactly what the saved list holds and it does not), and either lookup switched off (the judge's
``PROTECTING_SWITCHES``), and so does a raised ``report_min_severity``: it is the share floor AND the floor heuristic
findings are flagged from locally (``guard.reporting``), so a higher one stops flagging the lower ones (the judge's
``_settings``); lowering it applies at once. Sandbox mode is not weighed by the judge (it changes only where
this machine shares, never what it checks), so it applies at once, as on the dashboard.

Usage::

    fields = protection_settings.read(view)                # Settings' fields, from a read_settings() view
    payload.update(protection_settings.payload(change))    # the /api/settings parts of a SettingsChange

A change naming a category there is none of, one category twice, or a category with nothing to change raises
``models.BadRecord`` naming the field (the handler's 400 ``invalid_request`` with its ``param``).
"""

from __future__ import annotations

from typing import Any, Mapping, Optional

from .. import models
from ...kernel.config import DETECTION_CATEGORIES

#: The names a settings change could turn sharing on or off by: none is a SettingsChange field, and a change naming
#: one is refused in these words (DEC-275: the consent is the person's own, never a client's).
SHARING_FIELDS = ("report", "sharing", "sharing_on", "sharing_consent", "consent")
SHARING_REFUSED = ("community sharing is turned on or off only by the person, on the dashboard or with blackbox "
                   "report; a v1 change never names it")
#: The settings named the same in a SettingsChange and in the dashboard's Save, each sent as it is (and judged as the
#: Save is: either lookup off and a raised ``report_min_severity`` wait for the person, the rest applies at once).
SWITCHES = ("discover", "osv_lookup", "community_sandbox", "report_min_severity")


def read(view: Mapping[str, Any], sharing_on: Optional[bool] = None) -> dict[str, Any]:
    """The fields of ``models.Settings`` this module owns, from the settings view *view* and *sharing_on* (the app's
    ``Wiring.sharing_on``: None when it could not tell)."""
    saved = view.get("categories") if isinstance(view.get("categories"), Mapping) else {}
    labels = view.get("category_labels") if isinstance(view.get("category_labels"), Mapping) else {}
    return {"categories": tuple(_category(key, saved.get(key)) for key in DETECTION_CATEGORIES),
            "category_labels": {str(key): str(label) for key, label in labels.items()},
            "protected_paths": _texts(view.get("protected_paths")),
            "default_protected_paths": _texts(view.get("default_protected_paths")),
            **{name: view.get(name) is not False for name in ("discover", "osv_lookup")},
            "community_sandbox": view.get("community_sandbox") is True,
            "report_min_severity": _severity(view.get("report_min_severity"), "high"),
            "sharing_on": sharing_on}


def _severity(value: Any, default: str) -> str:
    return value if value in models.choices(models.CategorySetting, "min_severity") else default


def _texts(values: Any) -> tuple[str, ...]:
    return tuple(str(value) for value in values) if isinstance(values, (list, tuple)) else ()


def _category(key: str, policy: Any) -> models.CategorySetting:
    policy = policy if isinstance(policy, Mapping) else {}
    return models.CategorySetting(key=key, enabled=policy.get("enabled") is not False,
                                  min_severity=_severity(policy.get("min_severity"), "info"))


def payload(change: models.SettingsChange) -> dict[str, Any]:
    """The ``/api/settings`` payload parts of *change* this module owns (empty: it names none of them)."""
    out: dict[str, Any] = {"categories": _categories(change.categories)} if change.categories else {}
    if change.protected_paths is not None:   # the kernel's own check: a list of at most MAX_PROTECTED_PATHS, trimmed
        out["protected_paths"] = list(change.protected_paths)
    out.update({name: getattr(change, name) for name in SWITCHES if getattr(change, name) is not None})
    return out


def _categories(changes: tuple[models.CategoryChange, ...]) -> dict[str, dict[str, Any]]:
    """``{category: {"enabled"?, "min_severity"?}}``, as the dashboard's Save sends it (the kernel validates the values)."""
    out: dict[str, dict[str, Any]] = {}
    for index, each in enumerate(changes):
        where = f"categories[{index}]"
        if each.key not in DETECTION_CATEGORIES:
            raise models.BadRecord(f"there is no detection category {each.key!r}", param=f"{where}.key")
        if each.key in out:
            raise models.BadRecord(f"the category {each.key} is named twice", param=f"{where}.key")
        section = {name: value for name, value in (("enabled", each.enabled), ("min_severity", each.min_severity))
                   if value is not None}
        if not section:
            raise models.BadRecord(f"the change of {each.key} names neither enabled nor min_severity", param=where)
        out[each.key] = section
    return out


__all__ = ["SHARING_FIELDS", "SHARING_REFUSED", "SWITCHES", "payload", "read"]
