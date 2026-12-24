"""Records with every field filled, their field-by-field differences, and what the view must read of a name: what the read-only view's drift test
(``test_blackbox_viewer_field_drift.py``) builds and compares (BB-137, DEC-332)."""

from __future__ import annotations

import dataclasses
import types
import typing
from collections.abc import Mapping
from typing import Any

from _blackbox_loader import load_blackbox

CHOICES = load_blackbox("engine.models.choices").CHOICES
MARK = "MARKER-viewer-drift"
viewer = load_blackbox("engine.viewer")
HOSTS, READINGS = load_blackbox("kernel.agent_hosts"), load_blackbox("engine.readings")
BUILT_IN_LISTS = load_blackbox("shields.front").BUILT_IN_LISTS
_CANONICAL_TOOL = load_blackbox("community").canonical_tool
#: The agent catalogue, from its definitions: the hook hosts (``kernel.agent_hosts``) and the attach kinds.
AGENT_IDS = frozenset(HOSTS.BY_ID) | {HOSTS.HERMES_ID} | frozenset(READINGS.AGENT_NAMES)
AGENT_NAMES = frozenset(host.name for host in HOSTS.HOSTS) | {HOSTS.HERMES_NAME} | frozenset(READINGS.AGENT_NAMES.values())


# -- what the view must read of a name (AU1), from the definitions above, never from engine.viewer's own lists ------

def agent_id(value: str) -> str:
    return value if not value or value in AGENT_IDS else viewer.opaque(value)


def agent_name(value: str) -> str:
    return value if not value or value in AGENT_NAMES or value == HOSTS.UNKNOWN_AGENT else viewer.CUSTOM_AGENT


def tool(value: str) -> str:
    reported = _CANONICAL_TOOL(value)
    return value if reported == value.strip().lower() else viewer.MCP_TOOL if reported == "mcp-tool" else ""


def label(record: Any, value: str) -> str:
    if not value or value in AGENT_NAMES:
        return value
    if record.kind not in AGENT_IDS:
        return viewer.CUSTOM_AGENT
    return READINGS.AGENT_NAMES.get(record.kind) or HOSTS.product_name(record.kind)


# -- records with every field filled ---------------------------------------------------------------------------------

def dataclasses_in(annotation: Any) -> list[type]:
    """Every record class an annotation names (inside Optional, tuple, Mapping)."""
    if dataclasses.is_dataclass(annotation):
        return [annotation]
    return [found for argument in typing.get_args(annotation) for found in dataclasses_in(argument)]


def fill(annotation: Any, field: str, *, place: bool, flag: bool) -> Any:
    """A value of *annotation* with every part filled: texts are markers (with a "/" when *place*), bools *flag*."""
    if dataclasses.is_dataclass(annotation):
        return build(annotation, place=place, flag=flag)
    origin, arguments = typing.get_origin(annotation), typing.get_args(annotation)
    if origin in (typing.Union, types.UnionType):
        return fill(next(each for each in arguments if each is not type(None)), field, place=place, flag=flag)
    if origin is tuple:
        return (fill(arguments[0], field, place=place, flag=flag),)
    if origin in (Mapping, dict):
        return {"k": f"{MARK}{'/' if place else '-'}{field}"}
    simple = {str: f"{MARK}{'/' if place else '-'}{field}", bool: flag, int: 7, float: 7.5}
    if annotation in simple:
        return simple[annotation]
    raise TypeError(f"{field}: no filler for {annotation!r} — teach fill the new type")


def build(cls: type, *, place: bool, flag: bool) -> Any:
    """*cls* with EVERY field filled; a one_of field takes a valid word (the first choice, or the last when not
    *flag*: a finding's tier then reads both verified and local)."""
    hints, values = typing.get_type_hints(cls), {}
    for field in dataclasses.fields(cls):
        choices = field.metadata.get(CHOICES)
        if choices:
            values[field.name] = choices[0] if flag else choices[-1]
        else:
            values[field.name] = fill(hints[field.name], field.name, place=place, flag=flag)
    return cls(**values)


def differences(path: str, got: Any, want: Any) -> list[str]:
    """Each field where *got* and *want* differ, by its dotted path (nested records compared field by field)."""
    if dataclasses.is_dataclass(want) and type(got) is type(want):
        return [line for field in dataclasses.fields(want)
                for line in differences(f"{path}.{field.name}", getattr(got, field.name), getattr(want, field.name))]
    if isinstance(want, tuple) and isinstance(got, tuple) and len(got) == len(want):
        return [line for index, pair in enumerate(zip(got, want)) for line in differences(f"{path}[{index}]", *pair)]
    return [] if got == want else [f"{path}: read {got!r}, classified as {want!r}"]
