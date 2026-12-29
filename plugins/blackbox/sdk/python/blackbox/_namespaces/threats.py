"""The threat graph's namespace of a client (``bb.threats``): how current it is, one value's match, and for the owner
the sync, accepting a listing and one rule. Split out of :mod:`blackbox.namespaces` by the size alarm; use it through
``bb.threats``, never from here."""

from __future__ import annotations

from .. import models
from ..namespaces import _Namespace, _op
from ..pages import Change


class Threats(_Namespace):
    """The local threat graph."""

    def status(self) -> models.ThreatStatus:
        return self._get(_op("threats.status"), models.ThreatStatus)

    def lookup(self, value: str) -> models.ThreatMatch:
        """What the graph says about one exact value (a domain, an address, a package)."""
        return self._get(_op("threats.lookup"), models.ThreatMatch, value=value)


class OwnerThreats(Threats):
    def sync(self) -> models.Job:
        return models.Job.from_json(self._send(_op("threats.sync"), body={}).body)

    def accept_listing(self) -> Change[models.ListingAccepted]:
        """Accept that verified records the node listed before are gone; it waits for the person."""
        return self._change(_op("threats.accept_listing"), {}, models.ListingAccepted)

    def browse(self, *, tier: str = "public", limit: int = 100, offset: int = 0, category: str = "", ecosystem: str = "",
               search: str = "") -> models.GraphPage:
        """One page of a threat-graph tier (``public`` or ``community``) after the filters, with the totals of the whole
        filtered result."""
        params = {"tier": tier, "limit": limit, "offset": offset, "category": category, "ecosystem": ecosystem, "search": search}
        return self._get(_op("threats.browse"), models.GraphPage, **{key: value for key, value in params.items() if value != ""})

    def community(self) -> models.CommunityStats:
        """The community tier as this node holds it: its threats, corroboration, new today, contributing machines,
        this node's standing with the graph and whether it shares."""
        return self._get(_op("threats.community"), models.CommunityStats)

    def rule(self, identifier: str) -> models.ThreatRule:
        """What the verified graph says about one rule, by its identifier (a finding's rule id): ``NotFound`` when
        the graph does not list it."""
        return self._get(_op("threats.rule", identifier), models.ThreatRule)


__all__ = ["OwnerThreats", "Threats"]
