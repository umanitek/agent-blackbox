"""One example answer per v1 operation, built from the answer's own schema, for the spec and its reference pages.

Usage (inside :mod:`engine.contract` only)::

    with_examples(paths, schemas)   # every operation's 200 answer gains "example"

An example shows an answer's SHAPE: every field the record has, with a value of its type — a field's first known value
when it has some, an empty text, a zero, false, one item for a list, a nested record built the same way. It is built
from the schema (so it can not disagree with it; ``test_blackbox_sdk_contract_types`` checks the schema accepts it),
never written by hand. WHY no realistic values: they would be invented data in a public document; the field
descriptions carry the meaning. A record that holds itself (a sub-agent's sub-agents) is cut at :data:`MAX_DEPTH`: an
optional field there is null and a list empty.
"""

from __future__ import annotations

from typing import Mapping

#: How deep nested records are filled in.
MAX_DEPTH = 4
_SCALARS = {"string": "", "integer": 0, "number": 0, "boolean": False}


def example_of(schema: Mapping, schemas: Mapping[str, Mapping], depth: int = 0) -> object:
    """A value *schema* accepts (module doc)."""
    if "$ref" in schema:
        return example_of(schemas[schema["$ref"].rsplit("/", 1)[1]], schemas, depth + 1)
    if "anyOf" in schema:
        branches = list(schema["anyOf"])
        if depth >= MAX_DEPTH and {"type": "null"} in branches:
            return None
        return example_of(next(each for each in branches if each != {"type": "null"}), schemas, depth)
    if "enum" in schema:
        return schema["enum"][0]
    kind = schema.get("type")
    if kind == "array":
        return [] if depth >= MAX_DEPTH else [example_of(schema.get("items", {}), schemas, depth)]
    if kind == "object":
        properties = schema.get("properties", {})
        return {name: example_of(sub, schemas, depth) for name, sub in properties.items()}
    return _SCALARS.get(kind)


def with_examples(paths: Mapping[str, Mapping[str, dict]], schemas: Mapping[str, Mapping]) -> None:
    """Add ``example`` to every operation's 200 answer, but an internal one's (the shield's own bytes)."""
    for methods in paths.values():
        for operation in methods.values():
            if operation.get("x-internal"):
                continue
            content = operation["responses"]["200"]["content"]["application/json"]
            content["example"] = example_of(content["schema"], schemas)


__all__ = ["MAX_DEPTH", "example_of", "with_examples"]
