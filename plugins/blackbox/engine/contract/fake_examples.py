"""Each public v1 operation's example answer, for both clients' FakeEngines (DEC-348).

Usage (inside :mod:`engine.contract` only)::

    fake_answers()                  # {operation: the spec's example 200 answer}, public operations only
    python_examples_text()          # == plugins/blackbox/sdk/python/blackbox/testing/examples.py
    typescript_examples_text()      # == plugins/blackbox/sdk/typescript/src/generated/examples.ts

The answers are the spec's own examples (``examples``: every field, each a value of its type), so a fake that answers
one can not disagree with the spec, and the clients read it as the route's record. They show a shape, not data: a test
that needs data scripts its answer (``FakeEngine.answer``).
"""

from __future__ import annotations

import json

from .openapi import openapi_document

_PYTHON_HEAD = '''"""Each public v1 operation's example answer (the spec's), what the FakeEngine answers when a test scripted none.

GENERATED from the engine's contract by ``python -m plugins.blackbox.engine.contract``. Do not edit.
"""

import json

EXAMPLES: dict[str, object] = json.loads(r\'\'\'
'''
_TYPESCRIPT_HEAD = """// Each public v1 operation's example answer (the spec's), what the FakeEngine answers when a test scripted none.
//
// GENERATED from the engine's contract by `python -m plugins.blackbox.engine.contract`. Do not edit.

export const EXAMPLES: Readonly<Record<string, unknown>> = """


def fake_answers() -> dict[str, object]:
    """{operation id: its example 200 answer} for every operation the clients serve (never an internal one)."""
    found = {}
    for methods in openapi_document()["paths"].values():
        for operation in methods.values():
            if not operation.get("x-internal"):
                found[operation["operationId"]] = operation["responses"]["200"]["content"]["application/json"]["example"]
    return dict(sorted(found.items()))


def _json() -> str:
    """The answers as JSON, one operation a line (the generated files stay short and diff by operation)."""
    lines = [f" {json.dumps(op)}: {json.dumps(answer, separators=(',', ':'), ensure_ascii=False)}"
             for op, answer in fake_answers().items()]
    return "{\n" + ",\n".join(lines) + "\n}\n"


def python_examples_text() -> str:
    return _PYTHON_HEAD + _json() + "''')\n"


def typescript_examples_text() -> str:
    return _TYPESCRIPT_HEAD + _json().rstrip("\n") + ";\n"


__all__ = ["fake_answers", "python_examples_text", "typescript_examples_text"]
