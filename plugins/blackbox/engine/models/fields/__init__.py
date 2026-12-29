"""How the engine reads a public record's fields: the schema the contract generators read (:mod:`.schema`), and the
strict reading of a request body as its record (:mod:`.reading`). Moved here from ``engine/models`` by the folder
alarm; ``engine.models`` re-exports every name, so callers use it as before.

Usage::

    from plugins.blackbox.engine import models
    models.fields_of(models.Verdict); models.json_schema(models.Finding); models.read_record(models.Settings, body)
"""

from __future__ import annotations

from .reading import BadRecord, read_record
from .schema import FieldFact, choices, fields_of, json_schema

__all__ = ["BadRecord", "FieldFact", "choices", "fields_of", "json_schema", "read_record"]
