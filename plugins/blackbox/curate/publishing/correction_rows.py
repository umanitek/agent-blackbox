"""Correction rows — the quads a quorum-signed correction (P5) is written as.

Moved whole out of :mod:`.row_builders` (which re-exports these names, so callers are unchanged):
a correction is not a promotion category. :func:`correction_payload` is the flat payload the
curators sign; :func:`correction_quads` writes one signed row per target it names. The reader that
honours them is ``ruleset/live/corrections.py``.

Usage::

    payload = correction_rows.correction_payload(identifier, subjects, reason=..., source=...)
    code = consent.confirmation_code(signing.canonical_json([correction_rows.reviewed(payload)]))
    quads = correction_rows.correction_quads(envelope)
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Mapping, Sequence

from ...kernel import constants, rdf_terms, signing, threat_ids
from ..context import CORRECTION_STATEMENT
from .errors import RowBuildError

_BP = constants.BLACKBOX_PREDICATES
#: The source a curator-written correction names.
CURATION_SOURCE = "umanitek_curation"
MAX_CORRECTION_TARGETS, _CORRECTION_TEXT_MAX = 20, 200
_IRI_UNSAFE = frozenset('<>"{}|^`\\ \r\n\t')
_ACTIONS = (constants.DEFENDER_CORRECTION_SUPPRESS, constants.BB_CORRECTION_RESTORE)
#: The signed field that orders suppress and restore: stamped when the payload is built.
DECIDED_AT = "decidedAt"


def correction_payload(identifier: str, subjects: Sequence[str], *, reason: str, source: str,
                       action: str = constants.DEFENDER_CORRECTION_SUPPRESS, decided_at: str = "") -> dict[str, str]:
    """The flat payload the curators sign to suppress (or restore) *identifier*'s records — the
    *subjects* the verified graph holds for it, read first (F-031: a legacy row does not live at
    ``threat_uri(identifier)``) — and, for an IOC, the whole threat: its bb entity, with the type
    and value it hashes from, so one correction covers every source in both formats (the founder's
    default, 2026-11-29). *decided_at* (ISO 8601 UTC; now when empty) is signed: it orders
    suppress and restore. The reader honours only the targets inside this payload."""
    targets = sorted(set(subjects))
    if not 0 < len(targets) <= MAX_CORRECTION_TARGETS:
        raise RowBuildError(f"a correction names 1 to {MAX_CORRECTION_TARGETS} subjects, not {len(targets)}")
    if any(not target or len(target) > 512 or _IRI_UNSAFE & set(target) for target in targets):
        raise RowBuildError("a correction target must be a plain subject IRI")
    for label, text in (("reason", reason), ("source", source)):
        if not text.strip() or len(text) > _CORRECTION_TEXT_MAX or not text.isprintable():
            raise RowBuildError(f"a correction needs a one-line {label} of at most {_CORRECTION_TEXT_MAX} characters")
    if action not in _ACTIONS:
        raise RowBuildError(f"a correction is one of {_ACTIONS}")
    payload = {"action": action, "targetSubjects": " ".join(targets), "identifier": identifier,
               "reason": reason.strip(), "source": source.strip(),
               DECIDED_AT: decided_at or datetime.now(UTC).replace(microsecond=0).isoformat()}
    parsed = threat_ids.parse_ioc_identifier(identifier)
    if parsed is not None:   # the whole threat: its entity is a signed target like the subjects
        entity = threat_ids.entity_iri(*parsed)
        payload.update({"targetSubjects": " ".join([*targets, entity]), "targetEntity": entity,
                        "canonicalType": parsed[0], "normalizedValue": parsed[1]})
    return payload


def reviewed(payload: Mapping[str, str]) -> dict[str, str]:
    """What a curator reviews of a correction *payload*, which their confirmation code binds: every
    field but :data:`DECIDED_AT`. WHY: the code is shown by one run and typed into the next; the
    signing time differs between the two (BB-017), while everything the curator judged is the same.
    The time is still signed — stamped by the run that signs."""
    return {field: value for field, value in payload.items() if field != DECIDED_AT}


def correction_quads(envelope: signing.SignedEnvelope) -> list[rdf_terms.Quad]:
    """One bb ``Correction`` row per signed target — each looked-up subject, and the whole threat
    when the payload names its entity — each carrying the envelope: the shape the reader honours
    (``ruleset/live/corrections.py``). No ``g:identifier`` on purpose: the legacy identifier lane
    would compile such a row into a rule."""
    if envelope.statement_type != CORRECTION_STATEMENT or not envelope.signatures:
        raise RowBuildError(f"a correction row needs a signed {CORRECTION_STATEMENT} envelope")
    payload = envelope.payload
    action = payload.get("action")
    if action not in _ACTIONS:
        raise RowBuildError(f"only a {' or '.join(_ACTIONS)} correction is written")
    signed = rdf_terms.literal(envelope.to_text())
    prefix = f"urn:blackbox:correction:{threat_ids.stable_hash(payload.get('identifier', ''), 16)}:{envelope.sequence}"
    provenance = json.dumps({"decidedAt": payload.get("decidedAt", ""), "source": payload.get("source", "")}, sort_keys=True)
    entity = payload.get("targetEntity", "")
    quads = []
    for target in str(payload.get("targetSubjects", "")).split():
        subject = f"{prefix}:{threat_ids.stable_hash(target, 12)}"
        if target == entity:
            aimed = [rdf_terms.make_quad(subject, f"{_BP}targetEntity", rdf_terms.iri(entity)),
                     rdf_terms.make_quad(subject, constants.SOURCE_OBSERVATION_CANONICAL_TYPE_PRED, rdf_terms.literal(payload.get("canonicalType", ""))),
                     rdf_terms.make_quad(subject, constants.SOURCE_OBSERVATION_NORMALIZED_VALUE_PRED, rdf_terms.literal(payload.get("normalizedValue", "")))]
        else:
            aimed = [rdf_terms.make_quad(subject, f"{_BP}targetSubject", rdf_terms.iri(target))]
        quads += [
            rdf_terms.make_quad(subject, constants.RDF_TYPE, rdf_terms.iri(constants.BB_CORRECTION_TYPE_IRI)),
            *aimed,
            rdf_terms.make_quad(subject, f"{_BP}action", rdf_terms.literal(action)),
            rdf_terms.make_quad(subject, f"{_BP}reason", rdf_terms.literal(payload.get("reason", ""))),
            rdf_terms.make_quad(subject, constants.SOURCE_OBSERVATION_SOURCE_ID_PRED, rdf_terms.literal(CURATION_SOURCE)),
            rdf_terms.make_quad(subject, constants.SOURCE_OBSERVATION_PROVENANCE_JSON_PRED, rdf_terms.literal(provenance)),
            rdf_terms.make_quad(subject, constants.SIGNED_STATEMENT_PRED, signed),
        ]
    if not quads:
        raise RowBuildError("the signed correction names no target subject")
    rdf_terms.assert_quads_literal_size(quads, label="correction row")
    return quads
