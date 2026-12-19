"""One text per JSON-like value, for a digest: the same value always gives the same text, whatever the
order of its keys, and any value a config file can hold has one (YAML reads the key ``on:`` as true, which
``json.dumps(sort_keys=True)`` can not sort beside text).

Usage::

    hashlib.sha256(canonical_json(row).encode("utf-8")).hexdigest()
"""

from __future__ import annotations

import json
from typing import Any, Mapping


def canonical_json(value: Any) -> str:
    """*value* as text: a mapping as its sorted ``[type of key, key, value]`` rows, anything JSON does not
    know (a date) as its type and text. Only for a digest: the text may hold a secret."""
    return json.dumps(_plain(value), default=lambda other: f"{type(other).__name__}:{other}")


def _plain(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {"map": sorted(([type(key).__name__, str(key), _plain(each)] for key, each in value.items()), key=lambda row: row[:2])}
    return [_plain(each) for each in value] if isinstance(value, (list, tuple)) else value


__all__ = ["canonical_json"]
