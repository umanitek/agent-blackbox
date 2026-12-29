"""The OpenAPI document of ``/api/v1``, built from the route table and the public records (DEC-263).

Usage::

    openapi_text()   # the exact text committed as plugins/blackbox/sdk/openapi.json

Deterministic (sorted keys, fixed indent, a trailing newline) so the committed copy can be compared
byte for byte. The reference docs are generated from this document, so every operation carries its
summary and tag here, next to its route.
"""

from __future__ import annotations

import json

from .. import models
from .examples import with_examples
from .routes import AGENT, IDEMPOTENCY_KEY, IDEMPOTENCY_KEY_FORM, ROUTES, UNIDENTIFIED, Param, Route

#: The version of the v1 contract (additive changes raise the minor; a break is /api/v2).
API_VERSION = "1.0.0"
TOKEN_HEADER = "X-Blackbox-Token"
_ERROR = {"$ref": "#/components/responses/Error"}


def _ref(name: str) -> dict:
    return {"$ref": f"#/components/schemas/{name}"}


#: An internal row's body (design §14.2.3): the shield's own JSON, sent and read as exact bytes, never a public record.
_SHIELD_OWN = {"type": "object", "description": "The shield's own format (internal to Blackbox and its root helper); "
                                                "the exact bytes are what is signed."}


def _answer(route: Route) -> dict:
    if route.internal:
        return _SHIELD_OWN
    if not route.many:
        return _ref(route.response)
    return {"type": "object", "required": ["items"], "properties": {
        "items": {"type": "array", "items": _ref(route.response)},
        "next_cursor": {"anyOf": [{"type": "string"}, {"type": "null"}]},
        "total": {"type": "integer", "description": "How many there are in all, when the engine can tell it exactly."},
    }}


def _param_schema(param: Param) -> dict:
    """How the engine reads one query parameter: its type, and its words when it takes only some."""
    return {"type": param.kind, **({"enum": list(param.choices)} if param.choices else {})}


def _operation(route: Route) -> dict:
    operation: dict = {
        "operationId": route.operation, "summary": route.summary, "tags": [route.tag],
        "x-blackbox-scopes": list(route.scopes),
        "responses": {"200": {"description": "OK", "content": {"application/json": {"schema": _answer(route)}}},
                      "default": _ERROR},
    }
    # The read-only view's scope adds no scheme: its key is the view's proxy's, never a client's (DEC-332).
    if UNIDENTIFIED not in route.scopes:
        operation["security"] = [{"ownerKey": []}, {}] if AGENT in route.scopes else [{"ownerKey": []}]
    params = [{"name": param.name, "in": "query", "required": param.required, "description": param.description,
               "schema": _param_schema(param)} for param in route.params]
    if "{id}" in route.path:
        params.insert(0, {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}})
    if route.changes:
        params.append({"name": IDEMPOTENCY_KEY, "in": "header", "required": False,
                       "description": "Sent again with the same key, the same change answers its first outcome (marked "
                                      "Idempotent-Replayed: true) and is applied once; kept 10 minutes.",
                       "schema": {"type": "string", "pattern": f"^{IDEMPOTENCY_KEY_FORM}$"}})
    if params:
        operation["parameters"] = params
    if route.internal:
        operation["x-internal"] = True   # listed for the record; the public clients generate nothing for it
        if route.method == "POST":
            operation["requestBody"] = {"required": True, "content": {"application/json": {"schema": _SHIELD_OWN}}}
    if route.request:
        operation["requestBody"] = {"required": True, "content": {"application/json": {"schema": _ref(route.request)}}}
    if route.may_hold:
        operation["responses"]["428"] = {
            "description": "Held for the person's confirmation; it applies once they say yes.",
            "content": {"application/json": {"schema": {"type": "object", "required": ["approval"],
                                                         "properties": {"approval": _ref("Approval")}}}}}
    return operation


#: What the owner's header carries. WHY spelled out: an earlier text said "the owner key", and a client written from
#: the spec would then send the raw key to whatever answers the port, before any proof (the code-quality review).
OWNER_CREDENTIAL = ("A bearer derived from the owner key the engine writes in its home, HMAC-SHA256(key, "
                    "\"blackbox-bearer/v1\") in hex, never the key itself. It is sent only on a connection where the "
                    "engine first proved it holds the key: GET /api/v1/health?nonce=<fresh nonce> answers a proof "
                    "signed with HMAC-SHA256(key, \"blackbox-proof-key/v1\") over the nonce, the port and the "
                    "instance id, checked before the bearer goes out on that same connection.")

def openapi_document() -> dict:
    """The whole document as a dict."""
    paths: dict = {}
    for route in ROUTES:
        paths.setdefault(route.path, {})[route.method.lower()] = _operation(route)
    schemas = {name: models.json_schema(model) for name, model in models.MODELS.items()}
    with_examples(paths, schemas)
    return {
        "openapi": "3.1.0",
        "info": {"title": "Blackbox engine API", "version": API_VERSION,
                 "description": "The local Blackbox engine, on 127.0.0.1 only. Use it through the client "
                                "libraries (blackbox); this document is their contract."},
        "servers": [{"url": "http://127.0.0.1:9700"}],
        "paths": paths,
        "components": {
            "schemas": schemas,
            "securitySchemes": {"ownerKey": {"type": "apiKey", "in": "header", "name": TOKEN_HEADER,
                                             "description": OWNER_CREDENTIAL}},
            "responses": {"Error": {"description": "The request failed.", "content": {"application/json": {
                "schema": {"type": "object", "required": ["error"], "properties": {"error": _ref("ErrorBody")}}}}}},
        },
    }


def openapi_text() -> str:
    """The committed spec's exact text."""
    return json.dumps(openapi_document(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


__all__ = ["API_VERSION", "openapi_document", "openapi_text"]
