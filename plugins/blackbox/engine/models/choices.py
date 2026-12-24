"""A public record field that takes only some values (``one_of``), and the metadata key that names them (``CHOICES``).

Usage (inside :mod:`engine.models` only)::

    state: str = one_of("on", "degraded", "off")             # required, one of three
    kind: str = one_of("key", "authority", default="key")    # may be left out

WHY a module of its own: every records module uses it, ``records`` among them, and ``records`` imports
``shield_records``; held in ``records`` it could not be used by a module ``records`` imports. The spec and the
generated clients read the values back through ``schema.choices``.
"""

from __future__ import annotations

from dataclasses import field

#: The field metadata key that names a field's allowed values.
CHOICES = "choices"


def one_of(*values: str, default: object = None):
    """A field whose value is one of *values* (``default`` when the field may be left out)."""
    metadata = {CHOICES: tuple(values)}
    return field(metadata=metadata) if default is None else field(default=default, metadata=metadata)


__all__ = ["CHOICES", "one_of"]
