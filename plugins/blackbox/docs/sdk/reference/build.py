"""Render the SDK's HTTP API reference from the published contract, ``plugins/blackbox/sdk/openapi.json``.

Usage::

    python plugins/blackbox/docs/sdk/reference/build.py           # rewrite the reference pages
    python plugins/blackbox/docs/sdk/reference/build.py --check   # exit 1 when a page is out of date

It writes, next to this file:

* ``README.md``: what the reference covers, how to read it, and one line per group of operations;
* ``<group>.md``: one page per group (``agents``, ``check``, ``findings`` …), one section per operation: its method
  and path, what it does, who may call it, whether it changes Blackbox and may be held for the person, its
  parameters, what it takes and what it answers;
* ``records.md``: every record the API sends or takes, with its fields.

The pages are generated, never edited by hand: ``tests/plugins/test_blackbox_sdk_docs.py`` re-renders them and
fails when the committed copy differs, so the reference can not drift from the contract. The contract's own text
is written for the engine's builders and can cite internal records; :func:`public` removes those citations, so the
public pages carry the explanation only. A Builder: the spec is read once and each page is built from it.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Iterable, Mapping

HERE = Path(__file__).resolve().parent
SPEC = HERE.parents[2] / "sdk" / "openapi.json"
GENERATED = "<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->"
#: An internal record id (a decision, fix, lesson, issue) or a design-section mark, as the contract's text may cite.
_RECORD = r"(?:DEC|FIX|LES|KI|BB|BBD)-[A-Za-z0-9-]+|§\s?[0-9][0-9.]*"
#: A bracket that holds a citation: removed whole, with whatever else it cites.
_CITING_BRACKET = re.compile(r"\s*\([^()]*?(?:" + _RECORD + r")[^()]*\)")
_BARE_CITATION = re.compile(r"[:;,]?\s*(?:" + _RECORD + r")")
#: The verbs a scope list is said with.
SCOPE_WORDS = {"owner": "the person's own programs (owner)", "agent": "code an agent runs (agent)",
               "unidentified": "any local program (unidentified)",
               "viewer": "the dashboard's read-only view, with less in each answer (viewer)"}
HELD = "428"


def public(text: object) -> str:
    """*text* without internal citations, on one line."""
    plain = " ".join(str(text or "").split())
    plain = _CITING_BRACKET.sub("", plain)
    plain = _BARE_CITATION.sub("", plain)
    return re.sub(r"\s+([.,;:])", r"\1", plain).strip()


def _anchor(name: str) -> str:
    return re.sub(r"[^\w\- ]", "", name.strip().lower()).replace(" ", "-")


def type_of(schema: Mapping[str, object]) -> str:
    """A schema as a short type: a record link, a list, an enum, or a JSON type (``or null`` when it may be)."""
    if "$ref" in schema:
        name = str(schema["$ref"]).rsplit("/", 1)[-1]
        return f"[{name}](records.md#{_anchor(name)})"
    if "anyOf" in schema:
        options = [option for option in schema["anyOf"] if option.get("type") != "null"]
        nullable = len(options) < len(schema["anyOf"])
        shown = " or ".join(type_of(option) for option in options) or "null"
        return shown + (" or null" if nullable else "")
    if "enum" in schema:
        return " \\| ".join(f"`{value}`" for value in schema["enum"])
    kind = schema.get("type")
    if kind == "array":
        return "list of " + type_of(schema.get("items") or {})
    if kind == "object" and "additionalProperties" in schema:
        return "map of text to " + type_of(schema["additionalProperties"] or {})
    return {"string": "text", "integer": "whole number", "number": "number", "boolean": "true or false",
            "object": "object"}.get(str(kind), str(kind or "any"))


def _body_type(holder: Mapping[str, object]) -> str:
    content = holder.get("content") or {}
    schema = (content.get("application/json") or {}).get("schema") if isinstance(content, Mapping) else None
    return type_of(schema) if isinstance(schema, Mapping) else "nothing"


def _operation(path: str, method: str, op: Mapping[str, object]) -> list[str]:
    """One operation's section."""
    responses = op.get("responses") or {}
    lines = [f"## `{op['operationId']}`", "", f"`{method.upper()} {path}`", "", public(op.get("summary")), ""]
    if op.get("description"):
        lines += [public(op["description"]), ""]
    scopes = [SCOPE_WORDS.get(str(scope), str(scope)) for scope in op.get("x-blackbox-scopes") or ()]
    if HELD in responses:
        changes = "yes; it may be held until the person says yes (answer 428)"
    else:
        changes = "no, it only reads" if method.lower() == "get" else "yes"
    lines += ["- **Who may call it:** " + (", ".join(scopes) or "nobody through the SDK"),
              "- **Changes Blackbox:** " + changes]
    if op.get("requestBody"):
        lines.append("- **Takes:** " + _body_type(op["requestBody"]))
    ok = responses.get("200")
    lines.append("- **Answers:** " + (_body_type(ok) if ok else "nothing"))
    parameters = op.get("parameters") or ()
    if parameters:
        lines += ["", "| Parameter | In | Required | Type | What it is |", "|---|---|---|---|---|"]
        for parameter in parameters:
            lines.append(f"| `{parameter['name']}` | {parameter.get('in', '')} | "
                         f"{'yes' if parameter.get('required') else 'no'} | {type_of(parameter.get('schema') or {})} | "
                         f"{public(parameter.get('description'))} |")
    example = ((ok or {}).get("content") or {}).get("application/json", {}).get("example")
    if example is not None:
        # The shape of the answer: each field with a value of its type (the spec builds it from the schema).
        lines += ["", "Example answer:", "", "```json", json.dumps(example, indent=2), "```"]
    return lines


def _record(name: str, schema: Mapping[str, object]) -> list[str]:
    lines = [f"## {name}", ""]
    if schema.get("description"):
        lines += [public(schema["description"]), ""]
    properties = schema.get("properties") or {}
    if not properties:
        return lines + [f"Type: {type_of(schema)}.", ""]
    required = set(schema.get("required") or ())
    lines += ["| Field | Type | Always there |", "|---|---|---|"]
    for field, field_schema in properties.items():
        lines.append(f"| `{field}` | {type_of(field_schema)} | {'yes' if field in required else 'no'} |")
    return lines + [""]


def pages(spec: Mapping[str, object]) -> dict[str, str]:
    """Every reference page, by file name."""
    groups: dict[str, list[tuple[str, str, Mapping[str, object]]]] = {}
    for path, methods in spec["paths"].items():
        for method, op in methods.items():
            groups.setdefault(str((op.get("tags") or ["other"])[0]), []).append((path, method, op))
    built: dict[str, str] = {}
    index = [GENERATED, "", "# HTTP API reference", "",
             public(spec["info"].get("description")),
             "", f"API version {spec['info']['version']} (`/api/v1`). The Python and TypeScript clients call these "
             "operations for you; this reference says exactly what each one takes and answers.", "",
             "Each operation says who may call it: the person's own programs (**owner**), code an agent runs "
             "(**agent**), or any local program (**unidentified**); a few reads are also open to the dashboard's "
             "read-only view (**viewer**), which never changes anything. Blackbox decides which one a caller is, on every "
             "request. A change that lowers protection may be **held**: the engine answers 428 with the held change, "
             "and it applies once the person says yes.", "", "| Group | Operations |", "|---|---|"]
    for group in sorted(groups):
        operations = sorted(groups[group], key=lambda item: str(item[2]["operationId"]))
        body = [GENERATED, "", f"# {group}", "", "Back to [the reference](README.md).", ""]
        for path, method, op in operations:
            body += _operation(path, method, op) + [""]
        built[f"{group}.md"] = "\n".join(body).rstrip() + "\n"
        index.append(f"| [{group}]({group}.md) | {len(operations)} |")
    schemas = spec.get("components", {}).get("schemas", {})
    records = [GENERATED, "", "# Records", "", "Every record the API sends or takes. A client keeps any field it does "
               "not know yet, so an older client still works with a newer engine.", "", "Back to [the reference](README.md).", ""]
    for name in sorted(schemas):
        records += _record(name, schemas[name])
    built["records.md"] = "\n".join(records).rstrip() + "\n"
    index += ["", f"All {len(schemas)} records are on [one page](records.md).", ""]
    built["README.md"] = "\n".join(index)
    return built


def stale(built: Mapping[str, str], folder: Path = HERE) -> list[str]:
    """The pages whose committed copy differs from *built*, and committed pages *built* no longer has."""
    on_disk = {page.name for page in folder.glob("*.md")}
    differ = [name for name, text in built.items()
              if not (folder / name).is_file() or (folder / name).read_text(encoding="utf-8-sig") != text]
    return sorted(differ + [name for name in on_disk - set(built)])


def main(arguments: Iterable[str]) -> int:
    built = pages(json.loads(SPEC.read_text(encoding="utf-8-sig")))
    if "--check" in arguments:
        out_of_date = stale(built)
        print("\n".join(out_of_date) if out_of_date else "the reference is up to date")
        return 1 if out_of_date else 0
    for page in HERE.glob("*.md"):
        if page.name not in built:
            page.unlink()
    for name, text in built.items():
        (HERE / name).write_text(text, encoding="utf-8")
    print(f"wrote {len(built)} pages")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
