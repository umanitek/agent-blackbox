"""What a ruleset generation ANSWERS at check time — the live side of :class:`Ruleset`.

Pattern: Mixin. :class:`~..compiler.Ruleset` is a dataclass of compiled rules plus
the verified scope; these methods read ``verified_scope`` and the compiled
``dependency`` / ``ioc`` dicts and ask the node's local store for the rest.
They live here, not in compiler.py, because that file sits at its size alarm and
because asking is a different concern from compiling.

* :meth:`LiveAnswering.dependency_rules` / :meth:`LiveAnswering.ioc_rules` — what
  detection calls: live public rules first, compiled (community) rules fill the gaps.
* :meth:`LiveAnswering.verified_subset` — "which of these identifiers are verified?"
  for the curate queue, the confirmed pool and the shadow metrics.
* :meth:`LiveAnswering.live_browse` — one page of the live tiers for the dashboard.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Optional, Sequence

from ...kernel import threat_ids
from ...kernel.store import StoreClient, current_store_url
from . import browse, fallback_index, first_load
from .lookup import CLEAN, COULD_NOT_TELL, HIT, LookupAnswer, VerifiedLookup
from .scope import VerifiedScope


#: Why a package lookup could not tell while a verified graph is configured but its rules are not
#: loaded yet (a fresh install, a start or a restart: FIX-0619) — never "clean".
NOT_LOADED = "the verified threat rules are still loading"
#: Why a lookup could not tell with no store to ask (the read front is expected but not usable).
NO_STORE = "there is no store the verified threat rules can be read from"


class LiveAnswering:
    """Mixed into :class:`~..compiler.Ruleset`; expects ``verified_scope``, ``context_graph_id``,
    ``dependency``, ``ioc`` and ``iter_rules()`` on ``self``."""

    verified_scope: Optional[VerifiedScope]
    context_graph_id: str
    dependency: dict[str, dict[str, Any]]
    ioc: dict[str, dict[str, Any]]

    def iter_rules(self):  # pragma: no cover - provided by Ruleset
        raise NotImplementedError

    def live_lookup(self) -> Optional[VerifiedLookup]:
        """The live verified lookup for this generation, or None when no usable
        scope has been built yet (the compiled dicts then stand alone)."""
        scope = self.verified_scope
        if scope is None or not scope.ready:
            return None
        return VerifiedLookup(scope, StoreClient(current_store_url(scope.store_url)), fallback=fallback_index.OnDemandIndex.for_scope(scope))

    def _without_lookup(self) -> LookupAnswer:
        """The answer beside the compiled rules when no live lookup can run. "Clean" only for a graph
        that has nothing to look up: no graph, or one whose node has never listed an asset here and is
        not still on its first download. A
        scope that lost its assets, or has no store to ask, could not tell."""
        scope = self.verified_scope
        if scope is None or not self.context_graph_id:
            return LookupAnswer({}, CLEAN)
        reason = scope.listing_problem or ("" if scope.store_url else NO_STORE)
        if not reason and first_load.still_loading(self.context_graph_id):
            reason = first_load.STILL_LOADING   # nothing listed yet on a first install: not ready, never "clean"
        return LookupAnswer({}, COULD_NOT_TELL if reason else CLEAN, reason)

    def dependency_rules(self, candidates: Sequence[tuple[str, str, str]]) -> LookupAnswer:
        """Rules for these ``(ecosystem, name, version)`` candidates, keyed as
        ``dependency_key`` keys. PUBLIC rules come from the live lookup when this
        generation has one; the compiled ``dependency`` dict fills the keys it did
        not answer (community-materialised rules, or a fully compiled tier). Public
        therefore beats community by construction. A lookup that could not tell
        keeps that outcome even when the dict filled a hit. A verified graph that is
        configured and no lookup can run against: :meth:`_without_lookup`."""
        answer = self._live_answer(lambda lookup: lookup.dependencies(candidates))
        keys = [threat_ids.dependency_key(ecosystem, name, version) for ecosystem, name, version in candidates]
        ranges = threat_ids.version_ranges(candidates)   # a range admits every compiled version it could install
        keys += [key for key in (self.dependency if ranges else ()) if threat_ids.in_version_range(key, ranges)]
        return _fill_from_dict(answer, keys, self.dependency)

    def ioc_rules(self, identifiers: Sequence[str]) -> LookupAnswer:
        """Rules among these ``ioc:type:value`` identifiers (see :meth:`dependency_rules`
        for the live-then-compiled precedence and the outcome)."""
        answer = self._live_answer(lambda lookup: lookup.iocs(identifiers))
        return _fill_from_dict(answer, identifiers, self.ioc)

    def package_rules(self, packages: Sequence[tuple[str, str]]) -> LookupAnswer:
        """Rules of these ``(ecosystem, name)`` packages, any version (``VerifiedLookup.packages``), under the one
        outcome rule (:meth:`_live_answer`), the compiled ``dependency`` dict filling the keys the live lookup did not.
        WHY a scan of the dict: it is keyed by exact version and this asks for every version of a few names, for a
        person's one lookup (``ruleset.lookup_value``), never on the hook's path."""
        answer = self._live_answer(lambda lookup: lookup.packages(packages))
        prefixes = {threat_ids.dependency_key(ecosystem, name, "") for ecosystem, name in packages}
        keys = [key for key in self.dependency if key.rpartition("@")[0] + "@" in prefixes]
        return _fill_from_dict(answer, keys, self.dependency)

    def _live_answer(self, ask: Callable[[VerifiedLookup], LookupAnswer]) -> LookupAnswer:
        """THE outcome rule for a package or an indicator: the live lookup's answer (*ask*), where no row in a copy
        still on its first download is could-not-tell with the hits it found (BB-012, LES-159; an indicator followed
        no such rule and read "not listed" at 76 of 2,815 assets, BB-PENDING-702925); before any refresh built a
        scope for a configured graph, could-not-tell (NOT_LOADED); with no live lookup, :meth:`_without_lookup`."""
        lookup = self.live_lookup()
        if lookup is not None:
            answer = ask(lookup)
            if answer.known and first_load.still_loading(self.context_graph_id):
                answer = LookupAnswer(answer.rules, COULD_NOT_TELL, first_load.STILL_LOADING)
            return answer
        if self.context_graph_id and self.verified_scope is None and not getattr(self, "read_whole_for_action", False):
            # A verified graph is configured and no refresh has built a scope yet. An action-scoped
            # read that came back whole has answered for its values, and stays "clean".
            return LookupAnswer({}, COULD_NOT_TELL, NOT_LOADED)
        return self._without_lookup()

    def verified_subset(self, identifiers: Iterable[str]) -> set:
        """Which of *identifiers* the verified (public) tier lists: compiled public
        rules, plus live lookups for the ``dep:`` / ``ioc:`` ones. The curate queue,
        the confirmed pool and the shadow metrics ask this instead of materialising
        every public identifier (there are half a million). A lookup that could not
        tell simply finds nothing; :meth:`verified_subset_answer` says so."""
        return self.verified_subset_answer(identifiers)[0]

    def verified_subset_answer(self, identifiers: Iterable[str]) -> tuple[set, str]:
        """``(found, why it may be incomplete)`` — THE scan both readers use: the lenient
        :meth:`verified_subset` and the curate precheck, which refuses on any reason ("" =
        complete: no ``dep:`` / ``ioc:`` identifier, or every live lookup answered)."""
        wanted = {str(identifier) for identifier in identifiers}
        found = {str(rule.get("identifier") or "") for _cat, rule in self.iter_rules()
                 if rule.get("source") == "public" and rule.get("identifier") in wanted}
        dependencies = [parsed for identifier in wanted
                        if (parsed := threat_ids.parse_dependency_identifier(identifier)) is not None]
        iocs = [identifier for identifier in wanted if identifier.startswith("ioc:")]
        if not dependencies and not iocs:
            return found, ""
        lookup = self.live_lookup()
        if lookup is None:
            return found, "the live verified lookup is not ready"
        reason = ""
        for answer in ([lookup.dependencies(dependencies)] if dependencies else []) + ([lookup.iocs(iocs)] if iocs else []):
            if not answer.known and not reason:
                reason = f"the verified store could not tell ({answer.reason or 'no reason'})"
            found |= {rule["identifier"] for rule in answer.rules.values() if rule.get("identifier") in wanted}
        return found, reason

    def live_browse(self, **filters: Any) -> Optional[browse.LivePage]:
        """One page of the live public tiers for the dashboard (``category``,
        ``ecosystem``, ``needle``, ``offset``, ``limit`` — see :func:`browse.public_page`);
        None when this generation has no ready scope."""
        scope = self.verified_scope
        if scope is None or not scope.ready:
            return None
        return browse.public_page(scope, StoreClient(current_store_url(scope.store_url)), **filters)



def _fill_from_dict(answer: LookupAnswer, keys: Sequence[str],
                    compiled: dict[str, dict[str, Any]]) -> LookupAnswer:
    """The live answer plus every *key* the compiled dict holds that the lookup
    did not; HIT when anything matched unless the lookup could not tell."""
    rules = dict(answer.rules)
    for key in keys:
        if key not in rules and key in compiled:
            rules[key] = compiled[key]
    outcome = answer.outcome
    if outcome == CLEAN and rules:
        outcome = HIT
    return LookupAnswer(rules, outcome, answer.reason)
