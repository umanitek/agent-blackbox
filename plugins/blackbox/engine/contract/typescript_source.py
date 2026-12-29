"""The TypeScript client's records and route scopes (``sdk/typescript/src/generated/models.ts``), generated from the
public records and the route table, as the Python client's are (``client_source``).

Usage::

    typescript_models_text()     # the exact text committed in the TypeScript client
    typescript_decoders_text()   # its decoders (``src/generated/decode.ts``): one ``decodeX(body)`` per record

A decoder mirrors the Python client's ``_Record.from_json``: a field the answer carries is kept as sent, a missing one
takes the record's default (an empty list or map, or the nested record's own defaults, where the record builds one),
nested records and lists of them are decoded, and fields a newer engine adds are kept on the object. A missing field
the record must carry is an ``EngineError``, never an object that only claims the type.

Each record is an ``interface``: a field the record must carry is required, one with a default is
optional (``?``), ``Optional[...]`` adds ``| null``, a tuple is a ``readonly`` array, and a field with
known values is those strings or any string (an open enum: a newer engine's value still type-checks). Fields a newer engine adds simply ride along on the object.
"""

from __future__ import annotations

import json

from .. import models
from .routes import ROUTES

_HEADER = """// The engine SDK's records and route scopes, as the TypeScript client receives them.
//
// GENERATED from the engine's public records and route table (plugins/blackbox/engine) by
// `python -m plugins.blackbox.engine.contract`. Do not edit: change the source and regenerate.
"""
_TS = {"str": "string", "int": "number", "float": "number", "bool": "boolean", "map": "Record<string, string>",
       "object": "Record<string, unknown>"}


def _type(fact: models.FieldFact) -> str:
    if fact.kind == "record":
        one = fact.inner.__name__
    elif fact.choices:
        # An OPEN enum: the known values or any string (`string & {}` keeps the known ones in editors' completion).
        one = " | ".join([*(f'"{value}"' for value in fact.choices), "(string & {})"])
    else:
        one = _TS[fact.kind]
    if fact.many:
        one = f"readonly ({one})[]" if " | " in one else f"readonly {one}[]"
    return f"{one} | null" if fact.optional else one


def _interface(name: str, model: type) -> str:
    doc = " ".join((model.__doc__ or "").split())
    lines = ["", f"/** {doc} */", f"export interface {name} {{"]
    for fact in models.fields_of(model):
        lines.append(f"  {fact.name}{'' if fact.required else '?'}: {_type(fact)};")
    lines.append("}")
    return "\n".join(lines)


def _routes() -> str:
    rows = "\n".join(
        f'  {{ method: "{route.method}", path: "{route.path}", operation: "{route.operation}", '
        f'scopes: [{", ".join(repr(scope).replace(chr(39), chr(34)) for scope in route.scopes)}], '
        f'changes: {str(route.changes).lower()}, mayHold: {str(route.may_hold).lower()}, response: "{route.response}" }},'
        for route in ROUTES if not route.internal)   # the root helper's internal rows are not the client's
    return ("\n\n/** One v1 operation: its method, path and the scopes that may call it. */\n"
            "export interface Route {\n  method: string;\n  path: string;\n  operation: string;\n"
            "  scopes: readonly string[];\n  changes: boolean;\n  mayHold: boolean;\n  /** The record it answers with (its decoder: `decode.ts`). */\n  response: string;\n}\n\n"
            f"export const ROUTES: readonly Route[] = [\n{rows}\n];\n")


def typescript_models_text() -> str:
    """The committed TypeScript models' exact text."""
    body = "\n".join(_interface(name, model) for name, model in models.MODELS.items())
    return _HEADER + body + _routes()


_DECODE_HEADER = """// The TypeScript client's decoders: one per record, from a v1 answer's JSON to the record (`models.ts`).
//
// GENERATED from the engine's public records (plugins/blackbox/engine) by `python -m plugins.blackbox.engine.contract`.
// Do not edit: change the source and regenerate.

import { EngineError } from "../errors.ts";
import type * as m from "./models.ts";

type Json = Record<string, unknown>;

function fields(body: unknown): Json {
  return body !== null && typeof body === "object" && !Array.isArray(body) ? body as Json : {};
}

function need(d: Json, name: string, record: string): unknown {
  if (!(name in d)) throw new EngineError(`the engine's ${record} has no ${name}`);
  return d[name];
}

function nested(value: unknown, decode: (body: unknown) => unknown): unknown {
  if (Array.isArray(value)) return value.map(decode);
  return value !== null && typeof value === "object" ? decode(value) : value;
}

/** One field: its name, its default when missing (null: the record must carry it), and its record's decoder. */
type Field = readonly [name: string, fallback: (() => unknown) | null, decode?: (body: unknown) => unknown];

/** *body* as the record named *record* with these *spec* fields, the rest of its fields kept (Table: one reader). */
function decodeWith(body: unknown, record: string, spec: readonly Field[]): Json {
  const d = fields(body);
  const out: Json = { ...d };
  for (const [name, fallback, decode] of spec) {
    if (name in d) out[name] = decode ? nested(d[name], decode) : d[name];
    else out[name] = fallback === null ? need(d, name, record) : fallback();
  }
  return out;
}
"""


def _default(fact: models.FieldFact) -> str:
    """The TypeScript value a missing field takes, as the record's own default would."""
    if fact.default is None and not fact.optional:   # a default_factory: an empty container, or the nested defaults
        if fact.many:
            return "[]"
        return f"decode{fact.inner.__name__}({{}})" if fact.kind == "record" else "{}"
    return json.dumps(list(fact.default) if isinstance(fact.default, tuple) else fact.default)


def _arrow_value(value: str) -> str:
    """*value* as an arrow function's result: an object literal is wrapped, since `() => {}` is an empty function
    BODY (it returns undefined) while `() => ({})` returns an empty map."""
    return f"({value})" if value.startswith("{") else value


def _decoder(name: str, model: type) -> str:
    """One record's decoder: its field table, read by ``decodeWith`` (a table, so no decoder grows a branch per field)."""
    rows = []
    for fact in models.fields_of(model):
        fallback = "null" if fact.required else f"() => {_arrow_value(_default(fact))}"
        decode = f", decode{fact.inner.__name__}" if fact.kind == "record" else ""
        rows.append(f"  [{json.dumps(fact.name)}, {fallback}{decode}],")
    return "\n".join(["", f"const {name.upper()}_FIELDS: readonly Field[] = [", *rows, "];", "",
                      f"export function decode{name}(body: unknown): m.{name} {{",
                      f"  return decodeWith(body, {json.dumps(name)}, {name.upper()}_FIELDS) as unknown as m.{name};", "}"])


def typescript_decoders_text() -> str:
    """The committed TypeScript decoders' exact text (``src/generated/decode.ts``)."""
    body = "\n".join(_decoder(name, model) for name, model in models.MODELS.items())
    table = "\n".join(f"  {name}: decode{name}," for name in models.MODELS)
    return (_DECODE_HEADER + body + "\n\n/** Each record's decoder, by the record's name (a route's `response`). */\n"
            f"export const DECODERS: Record<string, (body: unknown) => unknown> = {{\n{table}\n}};\n")


__all__ = ["typescript_decoders_text", "typescript_models_text"]
