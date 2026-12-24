"""The v1 contract: the route table, the OpenAPI document and the client models generated from it.

Usage::

    from plugins.blackbox.engine import contract
    contract.ROUTES                 # every v1 operation, its scopes, its records
    contract.openapi_text()         # == plugins/blackbox/sdk/openapi.json
    contract.python_models_text()   # == plugins/blackbox/sdk/python/blackbox/models.py
    contract.python_routes_text()   # == plugins/blackbox/sdk/python/blackbox/routes.py
    contract.typescript_models_text()   # == plugins/blackbox/sdk/typescript/src/generated/models.ts
    contract.python_examples_text()     # == ...python/blackbox/testing/examples.py (the FakeEngines' answers)

Regenerate the committed files after changing a record or a route::

    python -m plugins.blackbox.engine.contract
"""

from __future__ import annotations

from pathlib import Path

from .client_source import (
    python_model_parts,
    python_models_text,
    python_record_text,
    python_routes_text,
)
from .fake_examples import python_examples_text, typescript_examples_text
from .openapi import API_VERSION, openapi_document, openapi_text
from .routes import AGENT, IDEMPOTENCY_KEY, IDEMPOTENCY_KEY_FORM, OWNER, RAW, ROUTES, UNIDENTIFIED, VIEWER, Param, Route
from .typescript_source import typescript_decoders_text, typescript_models_text

#: Where the generated files are committed (``plugins/blackbox/sdk/``).
SDK_FOLDER = Path(__file__).resolve().parents[2] / "sdk"
SPEC_FILE = SDK_FOLDER / "openapi.json"
PYTHON_MODELS_FILE = SDK_FOLDER / "python" / "blackbox" / "models.py"
PYTHON_RECORD_FILE = SDK_FOLDER / "python" / "blackbox" / "_record.py"
#: The folder the client's model parts (``python_model_parts``, paths relative to it) are written under.
PYTHON_CLIENT_FOLDER = SDK_FOLDER / "python" / "blackbox"
PYTHON_ROUTES_FILE = SDK_FOLDER / "python" / "blackbox" / "routes.py"
TYPESCRIPT_MODELS_FILE = SDK_FOLDER / "typescript" / "src" / "generated" / "models.ts"
TYPESCRIPT_DECODERS_FILE = SDK_FOLDER / "typescript" / "src" / "generated" / "decode.ts"
#: Both FakeEngines' example answers (``fake_examples``).
PYTHON_EXAMPLES_FILE = SDK_FOLDER / "python" / "blackbox" / "testing" / "examples.py"
TYPESCRIPT_EXAMPLES_FILE = SDK_FOLDER / "typescript" / "src" / "generated" / "examples.ts"


def write_generated() -> list[Path]:
    """Write the spec and the Python client models; return the paths written."""
    SPEC_FILE.write_text(openapi_text(), encoding="utf-8")
    PYTHON_MODELS_FILE.write_text(python_models_text(), encoding="utf-8")
    PYTHON_RECORD_FILE.write_text(python_record_text(), encoding="utf-8")
    parts = [PYTHON_CLIENT_FOLDER / name for name in python_model_parts()]
    for path, text in zip(parts, python_model_parts().values()):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    PYTHON_ROUTES_FILE.write_text(python_routes_text(), encoding="utf-8")
    TYPESCRIPT_MODELS_FILE.write_text(typescript_models_text(), encoding="utf-8")
    TYPESCRIPT_DECODERS_FILE.write_text(typescript_decoders_text(), encoding="utf-8")
    PYTHON_EXAMPLES_FILE.write_text(python_examples_text(), encoding="utf-8")
    TYPESCRIPT_EXAMPLES_FILE.write_text(typescript_examples_text(), encoding="utf-8")
    return [SPEC_FILE, PYTHON_MODELS_FILE, PYTHON_RECORD_FILE, *parts, PYTHON_ROUTES_FILE, TYPESCRIPT_MODELS_FILE,
            TYPESCRIPT_DECODERS_FILE, PYTHON_EXAMPLES_FILE, TYPESCRIPT_EXAMPLES_FILE]


__all__ = [
    "AGENT", "API_VERSION", "IDEMPOTENCY_KEY", "IDEMPOTENCY_KEY_FORM", "OWNER", "PYTHON_CLIENT_FOLDER", "PYTHON_EXAMPLES_FILE", "PYTHON_MODELS_FILE", "PYTHON_RECORD_FILE", "PYTHON_ROUTES_FILE", "RAW", "ROUTES", "SPEC_FILE", "TYPESCRIPT_DECODERS_FILE", "TYPESCRIPT_EXAMPLES_FILE", "TYPESCRIPT_MODELS_FILE", "UNIDENTIFIED", "VIEWER", "Param", "Route",
    "openapi_document", "openapi_text", "python_examples_text", "python_model_parts", "python_models_text", "python_record_text", "python_routes_text", "typescript_decoders_text", "typescript_examples_text", "typescript_models_text", "write_generated",
]
