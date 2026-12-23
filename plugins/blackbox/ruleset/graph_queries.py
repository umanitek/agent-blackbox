"""SPARQL builders for reading the VERIFIED threat graph.

Pure string builders — no I/O. Every untrusted value that reaches a query goes
through :func:`..kernel.sparql_text.sparql_string_literal`; IRIs are checked with
:func:`..kernel.sparql_text.is_safe_iri`. Used by :mod:`.fetching` (paged reads) and
:mod:`.compiler` (legacy proof reads).
"""

from __future__ import annotations

import json
import re
from typing import Sequence

from ..kernel import constants, sparql_text

_SELECT_COLUMNS = """?threat ?rdfType ?identifier ?severity ?name ?description ?pattern ?toolName ?argShape
       ?packageName ?packageVersion ?packageEcosystem ?advisoryId ?curated ?category ?skillName ?skillVersion
       ?dangerShape ?kind ?iocValue ?targetSubject ?correctionAction ?canonicalType ?observationCategory
       ?lifecycleStatus ?normalizedValue ?provenanceJson ?sourceId ?signedStatement ?targetEntity ?observes
       ?affectedJson ?skillRegistry ?contentSha256"""

_DEFENDER_PREFIXES = """PREFIX defender: <urn:defender:>
PREFIX dp: <urn:defender:p:>
PREFIX blackbox: <urn:blackbox:>
PREFIX bp: <urn:blackbox:p:>
PREFIX schema: <http://schema.org/>
"""
#: A wallet-namespaced graph id starts with its owner's address (lowercased here).
_WALLET_ADDRESS = re.compile(r"0x[0-9a-f]{40}")


#: The correction lane: target and action, plus the curator envelope literal a
#: post-pin correction must carry (trust-and-threat-lab R3, :mod:`.live.corrections`).
CORRECTION_PROPERTIES = f"""    OPTIONAL {{ ?threat dp:targetSubject ?targetSubject . }}
    OPTIONAL {{ ?threat dp:action ?correctionAction . }}
    OPTIONAL {{ ?threat <{constants.SIGNED_STATEMENT_PRED}> ?signedStatement . }}"""
#: The bb correction lane: exactly one target (a whole threat's entity — with the type and value it
#: hashes from —, one source's observation, or a d subject), the action, provenance, the envelope.
BB_CORRECTION_PROPERTIES = f"""    OPTIONAL {{ ?threat bp:targetEntity ?targetEntity . }}
    OPTIONAL {{ ?threat bp:targetObservation ?targetSubject . }}
    OPTIONAL {{ ?threat bp:targetSubject ?targetSubject . }}
    OPTIONAL {{ ?threat bp:canonicalType ?canonicalType . }}
    OPTIONAL {{ ?threat bp:normalizedValue ?normalizedValue . }}
    OPTIONAL {{ ?threat bp:action ?correctionAction . }}
    OPTIONAL {{ ?threat bp:provenanceJson ?provenanceJson . }}
    OPTIONAL {{ ?threat <{constants.SIGNED_STATEMENT_PRED}> ?signedStatement . }}"""


def _threat_cursor_filter(after: str) -> str:
    if not after:
        return ""
    return f"FILTER(STR(?threat) > {json.dumps(after, ensure_ascii=True)})"


def _paged(selection: str, cursor_filter: str, limit: int, rest: str, graph_uri: str, graph_prefix: str) -> tuple:
    """One page's WHERE body and its select columns: the next *limit* subjects matching *selection*
    (one pattern or VALUES per line) after the cursor, then *rest* (their properties, one per line).

    * ONE named graph (*graph_uri*): the whole body runs inside ``GRAPH <uri>``.
    * Every graph under *graph_prefix*: the sub-select pages the DISTINCT subjects of ALL those
      graphs together, and the outer part reads each subject's rows from every graph that holds it,
      with ``?g`` selected so the caller keeps only the confirmed assets (a sub-select inside
      ``GRAPH ?g`` LIMITed each graph, and the cursor skipped unread subjects: review 2026-11-26).
      Each pattern is in a ``GRAPH ?g`` of its own (:func:`_each_in_graph`).
    """
    def page_of(pattern: str) -> str:
        return (f"{{\n        SELECT DISTINCT ?threat WHERE {{\n            {pattern}\n            {cursor_filter}\n        }}\n"
                f"        ORDER BY STR(?threat)\n        LIMIT {int(limit)}\n    }}")

    if graph_prefix:
        in_prefix = f"FILTER(STRSTARTS(STR(?g), {json.dumps(graph_prefix)}))"
        body = (f"    {page_of(f'{_each_in_graph(selection, page=True)} {in_prefix}')}\n"
                f"  {_each_in_graph(selection + chr(10) + rest)}\n  {in_prefix}")
        return body, f"{_SELECT_COLUMNS} ?g"
    body = f"    {page_of(selection)}\n{rest}"
    if graph_uri:
        body = f"  GRAPH <{graph_uri}> {{\n{body}\n  }}"
    return body, _SELECT_COLUMNS


def _each_in_graph(lines: str, *, page: bool = False) -> str:
    """*lines* (a triple pattern, ``OPTIONAL { pattern }``, ``BIND`` or ``VALUES`` per line) with each
    pattern in a ``GRAPH ?g`` of its own; in a *page* sub-select the first pattern drives the read and
    each later one is a ``FILTER EXISTS``. WHY (BB-PENDING-695ab1): Oxigraph 0.5.8 plans a ``GRAPH ?g``
    group of several patterns or an OPTIONAL, joined with a sub-select or VALUES, as hash joins with
    NO keys — a cross join (a lane never finished on 2.6M rules and held a store core for hours) —
    and a page's second pattern as one too (5.5 s at 128k subjects, 1.4 s as an EXISTS)."""
    out, driving = [], None
    for line in dict.fromkeys(line.strip() for line in lines.split("\n") if line.strip()):
        if page and driving and not line.startswith(("BIND(", "VALUES ")):
            out.append(f"FILTER EXISTS {{ GRAPH ?g {{ {line} }} }}")
        elif line.startswith("OPTIONAL {"):
            out.append(f"OPTIONAL {{ GRAPH ?g {{ {line[len('OPTIONAL {'):-1].strip()} }} }}")
        else:
            out.append(line if line.startswith(("BIND(", "VALUES ")) else f"GRAPH ?g {{ {line} }}")
            driving = driving or not line.startswith(("BIND(", "VALUES "))
    return "\n    ".join(out)


def _defender_page_sparql(
    signal_type: str,
    properties: str,
    limit: int,
    after: str,
    graph_uri: str = "",
    *,
    graph_prefix: str = "",
    vocabulary: str = "defender",
    narrowed_by: str = "",
) -> str:
    """One page of *signal_type* subjects; *narrowed_by* is a pattern the PAGE itself must match
    (a type filter inside the sub-select, so a page never walks the subjects it would drop)."""
    body, columns = _paged(f"{narrowed_by}\n?threat a {vocabulary}:{signal_type} .", _threat_cursor_filter(after), limit,
                           f"    BIND({vocabulary}:{signal_type} AS ?rdfType)\n{properties}", graph_uri, graph_prefix)
    return f"""{_DEFENDER_PREFIXES}
SELECT DISTINCT {columns}
WHERE {{
{body}
}}
ORDER BY STR(?threat)
"""


def _source_observations_sparql(
    limit: int,
    after: str = "",
    graph_uri: str = "",
) -> str:
    """Fetch compact IOC observations without pulling citation triples."""
    cursor_filter = _threat_cursor_filter(after)
    body = f"""    {{
        SELECT ?threat WHERE {{
            ?threat a blackbox:SourceObservation .
            {cursor_filter}
        }}
        ORDER BY STR(?threat)
        LIMIT {int(limit)}
    }}
    BIND(blackbox:SourceObservation AS ?rdfType)
    OPTIONAL {{ ?threat bp:canonicalType ?canonicalType . }}
    OPTIONAL {{ ?threat bp:category ?observationCategory . }}
    OPTIONAL {{ ?threat bp:lifecycleStatus ?lifecycleStatus . }}
    OPTIONAL {{ ?threat bp:normalizedValue ?normalizedValue . }}
    OPTIONAL {{ ?threat bp:provenanceJson ?provenanceJson . }}
    OPTIONAL {{ ?threat bp:sourceId ?sourceId . }}
    OPTIONAL {{ ?threat bp:observes ?observes . }}"""
    if graph_uri:
        body = f"  GRAPH <{graph_uri}> {{\n{body}\n  }}"
    return f"""{_DEFENDER_PREFIXES}
SELECT DISTINCT {_SELECT_COLUMNS}
WHERE {{
{body}
}}
ORDER BY STR(?threat)
"""


def _threats_sparql(limit: int, after: str = "", graph_uri: str = "") -> str:
    return _defender_page_sparql(
        "DependencySignal",
        """    OPTIONAL { ?threat dp:kind ?kind . }
    OPTIONAL { ?threat dp:severity ?severity . }
    OPTIONAL { ?threat schema:name ?name . }
    OPTIONAL { ?threat schema:description ?description . }
    OPTIONAL { ?threat dp:package ?packageName . }
    OPTIONAL { ?threat dp:version ?packageVersion . }
    OPTIONAL { ?threat dp:ecosystem ?packageEcosystem . }
    OPTIONAL { ?threat dp:advisoryId ?advisoryId . }""",
        limit, after, graph_uri,
    )


def _defender_threats_sparql(
    limit: int,
    after: str = "",
    graph_uri: str = "",
) -> tuple:
    return (
        _threats_sparql(limit, after, graph_uri),
        _defender_page_sparql(
            "InjectionSignal",
            """    OPTIONAL { ?threat dp:kind ?kind . }
    OPTIONAL { ?threat dp:severity ?severity . }
    OPTIONAL { ?threat schema:name ?name . }
    OPTIONAL { ?threat schema:description ?description . }
    OPTIONAL { ?threat dp:pattern ?pattern . }""",
            limit, after, graph_uri,
        ),
        _defender_page_sparql(
            "SkillSignal",
            """    OPTIONAL { ?threat dp:kind ?kind . }
    OPTIONAL { ?threat dp:severity ?severity . }
    OPTIONAL { ?threat schema:name ?name . }
    OPTIONAL { ?threat schema:description ?description . }""",
            limit, after, graph_uri,
        ),
        _defender_page_sparql(
            "IocSignal",
            """    OPTIONAL { ?threat dp:kind ?kind . }
    OPTIONAL { ?threat dp:severity ?severity . }
    OPTIONAL { ?threat schema:name ?name . }
    OPTIONAL { ?threat schema:description ?description . }
    OPTIONAL { ?threat dp:iocType ?category . }
    OPTIONAL { ?threat dp:value ?iocValue . }""",
            limit, after, graph_uri,
        ),
        _defender_page_sparql(
            "CorrectionSignal",
            CORRECTION_PROPERTIES, limit, after, graph_uri,
        ),
        _defender_page_sparql("Correction", BB_CORRECTION_PROPERTIES, limit, after, graph_uri, vocabulary="blackbox"),
        _source_observations_sparql(limit, after, graph_uri),
    )


#: The verified tiers still COMPILED after DKG-lookup B6: scanned against text or
#: shapes, so they must live in memory. Dependency / IOC rules (hundreds of
#: thousands) are looked up live instead (:mod:`.live`).
SMALL_TIER_SIGNALS = (
    ("InjectionSignal", """    OPTIONAL { ?threat dp:kind ?kind . }
    OPTIONAL { ?threat dp:severity ?severity . }
    OPTIONAL { ?threat schema:name ?name . }
    OPTIONAL { ?threat schema:description ?description . }
    OPTIONAL { ?threat dp:pattern ?pattern . }"""),
    ("SkillSignal", """    OPTIONAL { ?threat dp:kind ?kind . }
    OPTIONAL { ?threat dp:severity ?severity . }
    OPTIONAL { ?threat schema:name ?name . }
    OPTIONAL { ?threat schema:description ?description . }"""),
    ("CorrectionSignal", CORRECTION_PROPERTIES),
)
#: The bb observations the compile keeps in memory: skills and injections, scanned against text
#: like their July twins (the IOC and package observations are looked up live instead).
BB_SMALL_TIER_NARROWING = 'VALUES ?canonicalType { "skill" "injection" }\n?threat bp:canonicalType ?canonicalType .'
BB_SMALL_TIER_OBSERVATION_PROPERTIES = """    OPTIONAL { ?threat bp:normalizedValue ?normalizedValue . }
    OPTIONAL { ?threat bp:lifecycleStatus ?lifecycleStatus . }
    OPTIONAL { ?threat bp:category ?observationCategory . }
    OPTIONAL { ?threat bp:provenanceJson ?provenanceJson . }
    OPTIONAL { ?threat bp:sourceId ?sourceId . }
    OPTIONAL { ?threat bp:observes ?observes . }
    OPTIONAL { ?threat bp:pattern ?pattern . }
    OPTIONAL { ?threat bp:skillSlug ?skillName . }
    OPTIONAL { ?threat bp:registry ?skillRegistry . }
    OPTIONAL { ?threat bp:contentSha256 ?contentSha256 . }"""


#: The bb records of the small tiers, read the same way (vocabulary ``blackbox``).
SMALL_TIER_BB_RECORDS = (
    ("Correction", BB_CORRECTION_PROPERTIES),
)


def _verified_small_tier_lanes(limit: int, after: str, vm_prefix: str) -> tuple:
    """The cursor-paged lanes that read the small verified tiers from EVERY
    assertion graph under *vm_prefix* at once (``?g`` in each row): the legacy
    ``g:identifier`` rules (escalation, fileaccess), then the defender signal
    types in :data:`SMALL_TIER_SIGNALS`. One read for 564 assets instead of 564."""
    return (
        _legacy_threats_sparql(limit, after, graph_prefix=vm_prefix),
        *(_defender_page_sparql(signal, properties, limit, after, graph_prefix=vm_prefix)
          for signal, properties in SMALL_TIER_SIGNALS),
        *(_defender_page_sparql(record, properties, limit, after, graph_prefix=vm_prefix, vocabulary="blackbox")
          for record, properties in SMALL_TIER_BB_RECORDS),
        _defender_page_sparql("SourceObservation", BB_SMALL_TIER_OBSERVATION_PROPERTIES, limit, after, graph_prefix=vm_prefix,
                              vocabulary="blackbox", narrowed_by=BB_SMALL_TIER_NARROWING),
    )


def _legacy_threats_sparql(
    limit: int,
    after: str = "",
    graph_uri: str = "",
    *,
    graph_prefix: str = "",
) -> str:
    body, columns = _paged("?threat g:identifier ?identifier .", _threat_cursor_filter(after), limit, """\
  ?threat g:identifier ?identifier .
  OPTIONAL { ?threat a ?rdfType . }
  OPTIONAL { ?threat g:kind ?kind . }
  OPTIONAL { ?threat g:severity ?severity . }
  OPTIONAL { ?threat schema:name ?name . }
  OPTIONAL { ?threat schema:description ?description . }
  OPTIONAL { ?threat g:pattern ?pattern . }
  OPTIONAL { ?threat g:toolName ?toolName . }
  OPTIONAL { ?threat g:argShape ?argShape . }
  OPTIONAL { ?threat g:packageName ?packageName . }
  OPTIONAL { ?threat g:packageVersion ?packageVersion . }
  OPTIONAL { ?threat g:packageEcosystem ?packageEcosystem . }
  OPTIONAL { ?threat schema:identifier ?advisoryId . }
  OPTIONAL { ?threat g:curated ?curated . }
  OPTIONAL { ?threat g:category ?category . }
  OPTIONAL { ?threat g:skillName ?skillName . }
  OPTIONAL { ?threat g:skillVersion ?skillVersion . }
  OPTIONAL { ?threat g:dangerShape ?dangerShape . }""", graph_uri, graph_prefix)
    return f"""{sparql_text.GUARDIAN_PREFIX}
PREFIX schema: <http://schema.org/>
SELECT DISTINCT {columns}
WHERE {{
{body}
}}
ORDER BY STR(?threat)
"""


def context_graph_data_uri(cg_id: str) -> str:
    value = str(cg_id or "").strip()
    if not sparql_text.is_safe_iri(value):
        return ""
    return f"did:dkg:context-graph:{value}"


def verifiable_memory_prefix(cg_id: str) -> str:
    """The IRI prefix every confirmed asset graph of verified graph *cg_id*
    starts with (``did:dkg:context-graph:<cg_id>/_verifiable_memory/``); ""
    for an id that is not safe to embed. Takes any verified graph — the
    configured one or its successor (trust-and-threat-lab R5) — so a reader can
    tell which graph an asset belongs to by its IRI alone."""
    data_graph = context_graph_data_uri(cg_id)
    return f"{data_graph}/_verifiable_memory/" if data_graph else ""


def _verified_partitions_sparql(cg_id: str) -> str:
    """The verified graph's VM assertion graphs, PINNED to the graph owner.

    KI-106 (Refine R0): any authorized publisher can write the verified
    graph, so only assets whose on-chain UAL sits in the owner's namespace
    (``did:dkg:<chain>/<owner>/<id>`` — the ``0x…`` prefix of a
    wallet-namespaced graph id) are read. Bench-checked 2026-10-01 on a
    mainnet node: all 178 verified assets carry the owner segment and no
    attribution predicate, so this is the key the data actually has. A graph
    id that is not wallet-namespaced is not pinned. (Pull-synced metadata is
    responder-asserted; the cryptographic pin is R7a's signed envelope.)
    """
    data_graph = context_graph_data_uri(cg_id)
    if not data_graph:
        return ""
    vm_prefix = verifiable_memory_prefix(cg_id)
    pin = owner_pin(cg_id)
    return f"""PREFIX dkg: <http://dkg.io/ontology/>
SELECT DISTINCT ?assertionGraph ?status WHERE {{
  GRAPH <{data_graph}/_meta> {{
    ?ka dkg:assertionGraph ?assertionGraph .
{pin}    OPTIONAL {{ ?ka dkg:status ?status . }}
  }}
  FILTER(STRSTARTS(STR(?assertionGraph), {json.dumps(vm_prefix)}))
}}
ORDER BY ?assertionGraph
"""


def owner_pin(cg_id: str) -> str:
    """The KI-106 owner pin as SPARQL lines (empty for a graph id that is not
    wallet-namespaced) — THE pin every read of the verified graph's _meta uses, the
    direct reads included. Written with the full kaUal IRI, so it fits a query with or
    without the ``dkg:`` PREFIX (a reader must never re-spell it)."""
    owner = str(cg_id).split("/", 1)[0].lower()
    if not _WALLET_ADDRESS.fullmatch(owner):
        return ""
    return (f"    ?ka <http://dkg.io/ontology/kaUal> ?kaUal .\n"
            f"    FILTER(CONTAINS(LCASE(STR(?kaUal)), {sparql_text.sparql_string_literal('/' + owner + '/')}))\n")


def _verified_partition_totals_sparql(cg_id: str) -> str:
    """ONE aggregate row: how many verified assets this node holds CONFIRMED,
    and their public triple count — for the dashboard's sync meter.

    Same owner pin and prefix as :func:`_verified_partitions_sparql`; bounded
    by construction (an aggregate, no listing — LES-013). The node's _meta
    holds only assets it has already downloaded, so this is "downloaded",
    never the graph's full size (that comes from the node's recovery backlog).
    """
    data_graph = context_graph_data_uri(cg_id)
    if not data_graph:
        return ""
    vm_prefix = verifiable_memory_prefix(cg_id)
    return f"""PREFIX dkg: <http://dkg.io/ontology/>
SELECT (COUNT(DISTINCT ?ka) AS ?assets) (SUM(?publicTriples) AS ?triples) WHERE {{
  GRAPH <{data_graph}/_meta> {{
    ?ka dkg:assertionGraph ?assertionGraph ;
        dkg:status ?status .
{owner_pin(cg_id)}    OPTIONAL {{ ?ka dkg:publicTripleCount ?publicTriples . }}
  }}
  FILTER(STR(?status) = "confirmed")
  FILTER(STRSTARTS(STR(?assertionGraph), {json.dumps(vm_prefix)}))
}}
"""


def signed_rows_sparql(graphs: Sequence[str], limit: int) -> str:
    """The facts lane's once-per-NEW-asset read (trust-and-threat-lab R2, §03.4):
    every triple of every SIGNED subject — one carrying the promotion envelope
    literal under ``SIGNED_STATEMENT_PRED`` — in *graphs*. VALUES-bound to the
    named graphs (index lookups, never a scan; LES-013/LES-040) and LIMITed, so
    a caller that gets *limit* rows back knows the answer may be cut short.
    "" when no graph IRI is safe to embed."""
    values = " ".join(filter(None, (sparql_text.sparql_iri(graph) for graph in graphs)))
    if not values:
        return ""
    return (f"SELECT ?g ?t ?p ?o WHERE {{ VALUES ?g {{ {values} }} GRAPH ?g {{ "
            f"?t <{constants.SIGNED_STATEMENT_PRED}> ?signed . ?t ?p ?o . }} }} LIMIT {int(limit)}")
