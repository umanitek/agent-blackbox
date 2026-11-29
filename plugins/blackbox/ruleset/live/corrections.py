"""Which verified-graph corrections a reader honours (trust-and-threat-lab R3).

WHY: a ``CorrectionSignal`` suppress row withdraws the threat it targets from
every tier. Before the legacy pin it was honoured unsigned, so anyone holding
the publishing wallet could un-block real threats. After the pin a correction
carries the same kind of curator envelope as a promoted rule, or it is ignored:

* a correction row in a LEGACY asset (one in the shipped, pin-verified legacy
  list) is honoured as before;
* any other correction counts only with a ``SIGNED_STATEMENT_PRED`` envelope of
  type ``blackbox.correction`` that the manifest in force for its asset accepts
  (``has_quorum``). A correction reduces enforcement, so the break-glass key
  counts toward it (K2, ``statement_order.reduces_enforcement``);
* the subjects come from the SIGNED payload (``targetSubjects``); the row's
  unsigned ``targetSubject`` only locates one of them. A row re-aimed at a
  subject its envelope does not name suppresses nothing (a transplanted
  envelope).

Signed payload of a correction (flat str->str, like every envelope)::

    {"action": "suppress", "targetSubjects": "urn:guardian:threat:a urn:guardian:threat:b"}

``targetSubjects`` is whitespace-separated: subject IRIs never contain
whitespace (``kernel.sparql_text.is_safe_iri``) but may contain commas.

Pattern: Specification — :func:`honoured_target` is the one test "does this
row suppress, and what". Pure: no I/O. Usage::

    suppressed = signed_suppressions(tagged_rows, manifests={graph: manifest_on_its_day},
                                     legacy=frozenset(legacy_graphs))   # legacy=None: no pin in force
    rs = compiler.build_from_rows(tagged_rows, pin=CorrectionPin(manifests, legacy))
"""

from __future__ import annotations

import json
from typing import Any, Iterable, Mapping, NamedTuple, Optional

from ...kernel import constants, signing, threat_ids
from ...kernel.dkg_client import extract_binding
from ...kernel.signing import key_manifest

#: The statement type a post-pin correction's envelope must carry (reduction-only, K2).
CORRECTION_STATEMENT = signing.statement_order.CORRECTION_STATEMENT
#: Signed payload field naming the subjects a correction may suppress.
TARGETS_FIELD = "targetSubjects"
#: Signed payload field naming what the correction does (suppress; bb also restore).
ACTION_FIELD = "action"
#: Signed payload field naming when a bb correction was decided (orders suppress and restore).
DECIDED_FIELD = "decidedAt"
#: The source tag of verified-graph rows; community rows never correct anything.
PUBLIC_SOURCE = "public"

#: One compiled row with its tier tag, as the refresh cycle hands it to the compiler.
TaggedRow = tuple[Mapping[str, Any], str]


class CorrectionPin(NamedTuple):
    """What decides which corrections count, carried into the compile as one value:
    ``manifests`` (assertion graph -> the key manifest in force for that asset) and
    ``legacy`` (the assertion graphs inside the verified legacy list; None = no
    legacy pin in force, every correction honoured). Unpacks into
    :func:`signed_suppressions`: ``signed_suppressions(rows, *pin)``."""

    manifests: Mapping[str, key_manifest.KeyManifest]
    legacy: Optional[frozenset[str]]


#: Before the legacy pin: every correction is honoured as it always was.
NO_PIN = CorrectionPin(manifests={}, legacy=None)


class Decision(NamedTuple):
    """What one honoured correction row decides: *target* — the subject it names (one source's
    observation or a d subject) or a whole threat's entity IRI; *suppress* — suppress (True) or
    restore (False); *decided* — when (ISO 8601 UTC, "" for a d correction); *identifier* — for an
    entity target, the threat's shared identifier, which every reader honours (else "")."""

    target: str
    suppress: bool
    decided: str
    identifier: str


def signed_suppressions(rows: Iterable[TaggedRow], manifests: Mapping[str, key_manifest.KeyManifest],
                        legacy: Optional[frozenset[str]]) -> frozenset[str]:
    """The threat subjects the PUBLIC corrections in *rows* withdraw: those whose latest honoured
    decision is suppress (a later bb restore undoes one).

    *rows* — ``(row, source)`` binding rows; a correction row carries ``rdfType``,
    ``correctionAction``, ``targetSubject`` (bb: or ``targetEntity`` with ``canonicalType`` and
    ``normalizedValue``), ``g`` (its assertion graph) and ``signedStatement`` (the envelope
    literal) when the correction lane read them. *manifests* — assertion graph -> the key
    manifest in force for that asset (an asset without one cannot pass a signature check).
    *legacy* — the assertion graphs inside the verified legacy list; None = no legacy pin is in
    force yet, so every correction is honoured as before the pin."""
    return frozenset(d.target for d in _latest(rows, manifests, legacy) if d.suppress and not d.identifier)


def signed_identifier_suppressions(rows: Iterable[TaggedRow], manifests: Mapping[str, key_manifest.KeyManifest],
                                   legacy: Optional[frozenset[str]]) -> frozenset[str]:
    """The threat IDENTIFIERS whole-threat bb corrections in *rows* suppress (latest decision
    suppress): one correction covers the threat for every source, in both record formats."""
    return frozenset(d.identifier for d in _latest(rows, manifests, legacy) if d.suppress and d.identifier)


def _latest(rows: Iterable[TaggedRow], manifests: Mapping[str, key_manifest.KeyManifest],
            legacy: Optional[frozenset[str]]) -> list[Decision]:
    """Each target's latest honoured decision. A tie keeps protection (restore wins): a
    correction only ever reduces enforcement, so when its order can not be told it does not."""
    latest: dict[str, Decision] = {}
    for row, source in rows:
        if source != PUBLIC_SOURCE:
            continue
        found = decision(row, manifests, legacy)
        if found is None:
            continue
        held = latest.get(found.target)
        if held is None or (found.decided, not found.suppress) > (held.decided, not held.suppress):
            latest[found.target] = found
    return list(latest.values())


def honoured_target(row: Mapping[str, Any], manifests: Mapping[str, key_manifest.KeyManifest],
                    legacy: Optional[frozenset[str]]) -> str:
    """The subject *row* suppresses, or "" when it is not a suppress correction this reader
    honours (see :func:`signed_suppressions` for the arguments)."""
    found = decision(row, manifests, legacy)
    return found.target if found is not None and found.suppress and not found.identifier else ""


def decision(row: Mapping[str, Any], manifests: Mapping[str, key_manifest.KeyManifest],
             legacy: Optional[frozenset[str]]) -> Optional[Decision]:
    """What *row* decides, or None when it is not a correction this reader honours: a d
    ``CorrectionSignal`` suppress, or a bb ``Correction`` (suppress or restore) with exactly one
    target — an entity counts only with the type and value it hashes from. After the legacy pin a
    correction outside the legacy list counts only with a quorum-signed envelope naming its target
    and its action."""
    rdf_type = extract_binding(row.get("rdfType"))
    action = extract_binding(row.get("correctionAction")).strip().lower()
    subject = extract_binding(row.get("targetSubject")).strip()
    entity = extract_binding(row.get("targetEntity")).strip()
    if rdf_type == constants.DEFENDER_CORRECTION_TYPE_IRI:
        if action != constants.DEFENDER_CORRECTION_SUPPRESS or not subject:
            return None
        found = Decision(subject, True, "", "")
    elif rdf_type == constants.BB_CORRECTION_TYPE_IRI:
        if action not in (constants.DEFENDER_CORRECTION_SUPPRESS, constants.BB_CORRECTION_RESTORE) or bool(subject) == bool(entity):
            return None
        identifier = _entity_identifier(row, entity) if entity else ""
        if entity and not identifier:
            return None
        found = Decision(entity or subject, action == constants.DEFENDER_CORRECTION_SUPPRESS, _decided_at(row), identifier)
    else:
        return None
    graph = extract_binding(row.get("g")).strip()
    if legacy is None or graph in legacy:
        return found
    manifest = manifests.get(graph)
    if manifest is None:
        return None
    signed = _signed(extract_binding(row.get("signedStatement")), manifest)
    if signed is None or found.target not in signed.targets or signed.action != action:
        return None
    # WHY the SIGNED time: the row's own decidedAt is unsigned, so a replayed old suppress dated
    # later could otherwise outrank a newer signed restore.
    return found._replace(decided=signed.decided) if rdf_type == constants.BB_CORRECTION_TYPE_IRI else found


def _entity_identifier(row: Mapping[str, Any], entity: str) -> str:
    """The shared identifier of the threat *entity* names, from the type and value the correction
    carries — "" unless they hash to that entity (a re-aimed value suppresses nothing)."""
    kind = extract_binding(row.get("canonicalType")).strip().lower()
    value = extract_binding(row.get("normalizedValue"))
    if kind not in threat_ids.IOC_TYPES or not value:
        return ""
    canonical = threat_ids.normalize_ioc_value(kind, value)
    return threat_ids.ioc_identifier(kind, canonical) if threat_ids.entity_iri(kind, canonical) == entity else ""


def _decided_at(row: Mapping[str, Any]) -> str:
    raw = extract_binding(row.get("provenanceJson"))
    try:
        value = json.loads(raw).get("decidedAt") if raw else ""
    except (TypeError, ValueError, AttributeError):
        return ""
    return value if isinstance(value, str) else ""


class _Signed(NamedTuple):
    """What a quorum-signed correction envelope says: its action, targets and decision time."""

    action: str
    targets: frozenset[str]
    decided: str


def _signed(text: str, manifest: key_manifest.KeyManifest) -> Optional[_Signed]:
    """The signed fields of a quorum-signed correction envelope; None for one that is missing,
    malformed, of another type or short of quorum."""
    envelope = signing.from_text(text) if text else None
    if envelope is None or not manifest.has_quorum(envelope, statement_type=CORRECTION_STATEMENT):
        return None
    payload = envelope.payload
    return _Signed(str(payload.get(ACTION_FIELD, "")).strip().lower(),
                   frozenset(str(payload.get(TARGETS_FIELD, "")).split()), str(payload.get(DECIDED_FIELD, "")).strip())
