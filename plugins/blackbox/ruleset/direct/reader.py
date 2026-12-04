"""Action-scoped detection reads from local DKG; no exported graph cache."""
from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass

from ..compiler import Ruleset, build_from_rows
from ..partitions.rows import rows_from_triples
from .. import curator_tier
from ...kernel.dkg_client import extract_binding, DkgError
from .client import GraphReadUnavailable, LocalGraphClient, local_url
from .queries import candidate_query, candidates, selected_query


logger = logging.getLogger(__name__)


@dataclass
class DetectionRead:
    rules: Ruleset
    state: str = "unavailable"
    code: str = "QUERY_UNAVAILABLE"
    query_id: str = ""
    observed_at: str = ""
    chain_evidence_mode: str = "rpc-only"
    community_state: str = "unavailable"

    def evidence(self):
        return {"backend": "dkg", "state": self.state, "code": self.code,
                "coverage": "local-confirmed-subset", "graph_complete": None, "query_id": self.query_id,
                "observed_at": self.observed_at, "chain_evidence_mode": self.chain_evidence_mode,
                "community_state": self.community_state}


def read_for_action(cfg, tool: str, args, *, client=None) -> DetectionRead:
    result = DetectionRead(Ruleset(context_graph_id=cfg.context_graph_id),
                           chain_evidence_mode=cfg.snapshot_sync.mode if getattr(cfg, "snapshot_sync", None) else "rpc-only")
    try:
        validate_config(cfg)
        client = client or LocalGraphClient(cfg)
        identifiers, packages = candidates(tool, args)
        reply = read_candidates(cfg, client, identifiers, packages)
        result.rules = compile_reply(cfg, reply)
        curator_tier.apply_curator_tier(result.rules, client, cfg)
        if getattr(result.rules, "curator_read_unavailable", False):
            raise GraphReadUnavailable("QUERY_AUTHORITY_UNAVAILABLE")
        if getattr(client, "failure_code", ""):
            raise GraphReadUnavailable(client.failure_code)
        from .community import attach
        result.community_state = "last-good" if attach(result.rules, cfg) else "unavailable"
        result.state, result.code = "available", ""
        # Only now: a read that failed part-way stays "could not tell" for packages (FIX-0619).
        result.rules.read_whole_for_action = True
        result.query_id, result.observed_at = reply["queryId"], reply["observedAt"]
    except GraphReadUnavailable as exc:
        result.code = exc.code
    except ValueError:
        result.code = "QUERY_RULE_LIMIT"
    except DkgError:
        result.code = "QUERY_UNAVAILABLE"
    except Exception:
        # A malformed rule/adapter must never bypass independent local checks.
        logger.exception("blackbox: action-scoped graph response could not be processed")
        result.code = "QUERY_MALFORMED_RESPONSE"
    return result


def read_candidates(cfg, client, identifiers, packages):
    # Bound identities before joining their properties. Expanding all package
    # aliases into triples in one query makes the store do a much larger join.
    selected = client.bounded(candidate_query(cfg.context_graph_id, identifiers, packages, entities_only=True),
                              cfg.context_graph_id, max_rows=2048)
    rows = selected["result"]["bindings"]
    return client.bounded(selected_query(cfg.context_graph_id, rows), cfg.context_graph_id) if rows else selected


def validate_config(cfg):
    """Require a local node; public reads and community state use separate models."""
    local_url(cfg.dkg_url)  # validate locality even when a test injects a reader


def compile_reply(cfg, reply):
    """Compile only a bounded query result. It is never stored or shared across profiles."""
    partitions = defaultdict(list)
    provenance = defaultdict(set)
    for row in reply["result"]["bindings"]:
        if any(not extract_binding(row.get(key)) for key in ("sourceGraph", "ka", "threat", "p")) or "o" not in row:
            raise GraphReadUnavailable("QUERY_MALFORMED_RESPONSE")
        provenance[extract_binding(row["threat"])].add((extract_binding(row["sourceGraph"]), extract_binding(row["ka"])))
        partitions[extract_binding(row["sourceGraph"])].append(tuple(extract_binding(row[key]) for key in ("threat", "p", "o")))
    rows = []
    for graph, triples in sorted(partitions.items()):
        rows.extend(rows_from_triples(graph, triples, max_rows=2048 - len(rows)))
    rules = build_from_rows(rows)
    rules.context_graph_id = cfg.context_graph_id
    for _, rule in rules.iter_rules():
        rule["graph_provenance"] = [{"assertion_graph": graph, "asset": ka}
                                    for graph, ka in sorted(provenance.get(rule.get("subject"), ()))]
    return rules

__all__ = ["compile_reply", "validate_config"]
