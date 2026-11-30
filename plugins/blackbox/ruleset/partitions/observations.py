"""Which bb source observations count: for each source and threat, the latest one.

A bb record (``urn:blackbox:SourceObservation``) is one source saying one thing about one threat
at one source revision, and records are never edited: when a source drops a threat, the
publisher adds a NEWER record from that source with ``lifecycleStatus`` ``withdrawn``. So the
record that counts for a (``sourceId``, threat) pair is the one with the newest ``fetchedAt``
(in its provenance); every older one is superseded. A threat stays listed while at least one
source's latest record is active (and no correction suppresses it — that is the compiler's).

The threat is the record's ``bb:observes`` entity (one per threat across sources); a record
without one is keyed on its type and value, which name the same entity. Two records of one
source with the same ``fetchedAt`` keep the active one: when the order can not be told, the
protective reading wins (LES-159). d (``urn:defender:``) rows are never superseded here.

Usage (the compiler and the live lookup both call it over every row they read)::

    superseded = partitions.superseded(rows)    # subjects of records that no longer count
    rows = [row for row in rows if subject(row) not in superseded]
"""

from __future__ import annotations

import json
from typing import Any, Iterable

from ...kernel import constants
from ...kernel.dkg_client import extract_binding

#: The lifecycle a counting bb record has.
ACTIVE = "active"


def superseded(rows: Iterable[dict[str, Any]]) -> frozenset[str]:
    """Subjects of the bb observation rows in *rows* that a newer record from the same source
    about the same threat replaces. *rows* are binding rows as ``partitions.rows_from_triples``
    builds them; rows of other types are ignored."""
    latest: dict[tuple[str, str], tuple[tuple[str, bool], str]] = {}
    seen: set[str] = set()
    for row in rows:
        if extract_binding(row.get("rdfType")) != constants.SOURCE_OBSERVATION_TYPE_IRI:
            continue
        subject = extract_binding(row.get("threat"))
        if not subject or subject in seen:
            continue
        seen.add(subject)
        key = (extract_binding(row.get("sourceId")), _entity(row))
        rank = (_fetched_at(row), extract_binding(row.get("lifecycleStatus")).strip().lower() == ACTIVE)
        if key not in latest or rank > latest[key][0]:
            latest[key] = (rank, subject)
    kept = {subject for _rank, subject in latest.values()}
    return frozenset(seen - kept)


def _entity(row: dict[str, Any]) -> str:
    observed = extract_binding(row.get("observes"))
    if observed:
        return observed
    return extract_binding(row.get("canonicalType")).strip().lower() + ":" + extract_binding(row.get("normalizedValue"))


def _fetched_at(row: dict[str, Any]) -> str:
    """The record's ``fetchedAt`` (ISO 8601 UTC, so text order is time order); "" when absent."""
    raw = extract_binding(row.get("provenanceJson"))
    try:
        value = json.loads(raw).get("fetchedAt") if raw else ""
    except (TypeError, ValueError, AttributeError):
        return ""
    return value if isinstance(value, str) else ""
