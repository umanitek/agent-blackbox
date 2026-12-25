"""The engine SDK's threat screen's records, as the client receives them: a part of ``models.py``, which re-exports them.

GENERATED from ``plugins/blackbox/engine/models/threat_records.py`` by ``python -m plugins.blackbox.engine.contract``.
Do not edit: change the records and regenerate. Import them from ``blackbox.models``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import ClassVar, Literal, Mapping, Optional

from .._record import _Record


@dataclass(frozen=True)
class TierProgress(_Record):
    """One tier's sync progress: how many rules it holds (``count``), its ``state`` (Blackbox's word, such as ``ready``, ``syncing``, ``empty``, ``unreachable``, ``not-subscribed``, ``paused``) and the ``label`` a page shows for it."""

    count: int = 0
    state: str = ''
    label: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class GraphSyncProgress(_Record):
    """Each tier's sync progress: the verified graph (``public``) and the community's reports (``community``, live on its own: a pulse can change it with no verified sync at all)."""

    _NESTED: ClassVar[dict[str, type]] = {"public": TierProgress, "community": TierProgress}

    public: Optional[TierProgress] = None
    community: Optional[TierProgress] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class LookupSource(_Record):
    """Where a verified check's answer comes from right now (the dashboard's verified-sync meter): ``state`` — ``live`` (the store answers), ``loading`` (it answers, but its first download is not complete), ``partial`` (it answers, but some verified assets are not believed: checks flag, clear nothing), ``fallback`` (the store is down and the opt-in local index answers), ``paused`` (the store is down and nothing answers), ``not-live`` (no store yet) or ``unknown`` (the node is not answering); ``label`` the few words beside the mark, ``text`` the sentence."""

    state: Literal["live", "loading", "partial", "fallback", "paused", "not-live", "unknown"] | str = 'unknown'
    label: str = ''
    text: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ThreatStatus(_Record):
    """The local copy of the threat graph: how current it is and how many rules it holds. The owner also reads the verified-sync meter (null for anyone else: it says what this machine holds): assets the node downloaded (``downloaded_assets``, with ``downloaded_triples``), turned into rules (``compiled_assets``), the graph's size (``graph_assets``: None while the node has not said it), ``percent_downloaded``, the sync's step as a sentence (``phase_text``, "" when there is nothing to say) and where verified answers come from (``lookups``), each tier's progress (``sync_progress``) and ``community_version`` (it moves when the community tier changes: a page reloads its community view on it). A number nobody could read is None, never 0."""

    _NESTED: ClassVar[dict[str, type]] = {"lookups": LookupSource, "sync_progress": GraphSyncProgress}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"state"})

    state: Literal["synced", "syncing", "behind", "unavailable", "unknown"] | str = ""
    verified_rules: int = 0
    community_rules: int = 0
    last_sync: Optional[float] = None
    downloaded_assets: Optional[int] = None
    compiled_assets: Optional[int] = None
    graph_assets: Optional[int] = None
    downloaded_triples: Optional[int] = None
    percent_downloaded: Optional[float] = None
    phase_text: Optional[str] = None
    lookups: Optional[LookupSource] = None
    sync_progress: Optional[GraphSyncProgress] = None
    community_version: Optional[str] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ThreatMatch(_Record):
    """What the threat graph says about one value (a domain, an address, a package). ``checked`` names every check made ("npm package", "pypi package", "domain", …: a bare name is checked as a package in every ecosystem the graph holds, and as a domain too only when it could be one), ``matches`` every identifier that matched, and ``hint`` asks for ``ecosystem:name@version`` when the check was not that exact one ("" when it was)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"value"})

    value: str = ""
    found: bool = False
    tier: Optional[str] = None
    category: Optional[str] = None
    severity: Optional[str] = None
    title: Optional[str] = None
    checked: tuple[str, ...] = ()
    matches: tuple[str, ...] = ()
    hint: str = ''
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CommunityStats(_Record):
    """The community tier as this node holds it: its threats (``community_threats``), those 2 or more reporters corroborate (``corroborated_2plus``), the ones first and last seen in the last day (``new_today``, from this node's own observations, never a reporter's clock), how many machines contribute (``contributing_agents``, distinct verified signers; None with no graph set), this node's standing with the graph as a sentence (``join_text``, ``admission_text``; None with no graph set) and whether it shares its own reports (``sharing_enabled``: read only here; only the person turns sharing on)."""

    community_threats: int = 0
    corroborated_2plus: int = 0
    new_today: int = 0
    contributing_agents: Optional[int] = None
    join_text: Optional[str] = None
    admission_text: Optional[str] = None
    sharing_enabled: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class GraphCount(_Record):
    """How many rows of a graph page's whole filtered result have one ``name`` (a category or an ecosystem)."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"name"})

    name: str = ""
    count: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class GraphRow(_Record):
    """One threat of a graph page: its ``identifier``, ``category`` (always from the identifier), ``severity`` and ``name``; a community row also its ``stage`` and ``stage_reason``, its ``enforcement`` and how many reporters (``reporter_count``). Community text is other people's: sanitised and capped. Never a rule's pattern."""

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"identifier"})

    identifier: str = ""
    category: str = ''
    severity: str = ''
    name: str = ''
    stage: str = ''
    stage_reason: str = ''
    enforcement: str = ''
    reporter_count: int = 0
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class GraphPage(_Record):
    """One page of a threat-graph tier (``public`` or ``community``): its ``rows`` from ``offset`` (at most ``limit``), the ``total`` of the whole filtered result, whether more follow (``partial``), and that result's ``category_totals`` and ``ecosystem_totals``. ``live_unavailable`` says why the public tier's live part (its dependency and indicator tiers, read from the node's store) is missing ("" when it answered), and ``total_capped`` that a search stopped counting at its cap (read the total as "this many or more")."""

    _NESTED: ClassVar[dict[str, type]] = {"rows": GraphRow, "category_totals": GraphCount, "ecosystem_totals": GraphCount}

    tier: Literal["public", "community"] | str = 'public'
    total: int = 0
    partial: bool = False
    offset: int = 0
    limit: int = 0
    rows: tuple[GraphRow, ...] = ()
    category_totals: tuple[GraphCount, ...] = ()
    ecosystem_totals: tuple[GraphCount, ...] = ()
    live_unavailable: str = ''
    total_capped: bool = False
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class CommunityStanding(_Record):
    """What the community tier says of one identifier: its ``stage`` (Blackbox's closed word: how far the reports went) and ``stage_reason``, its ``enforcement`` (community rules only flag), how many ``reporters`` it has, and when THIS node first and last saw a report (``first_seen``, ``last_seen``: epoch seconds; None when unknown). The words come from reports other people sent: control characters are stripped and each is capped."""

    stage: str = ''
    stage_reason: str = ''
    enforcement: str = ''
    reporters: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None
    extra: Mapping[str, object] = field(default_factory=dict)

@dataclass(frozen=True)
class ThreatRule(_Record):
    """One rule of the threat graph, by its ``identifier``: a ``verified`` rule, or a ``community`` one when only the community tier lists it. ``name`` and ``severity`` are the graph's; ``advisory_id`` an advisory it names. ``community`` is what the community tier says of the same identifier (None when it does not list it). ``category`` is the identifier's kind of rule (dependency, injection, escalation, fileaccess, skill, secret, ioc, other); ``kind`` what the graph calls the threat (malware, phishing, vulnerability, …). A package rule names its ``ecosystem``, ``package``, ``version`` and ``fixed_version``; an injection its ``owasp`` category; an escalation its ``tool`` and ``arg_shape``; a file access its ``tool`` and ``file_category``; an indicator its ``ioc_type`` and the feed it came from (``source_id``); a skill its ``skill``, ``skill_version`` and ``danger_shape``. ``references`` are advisories and links (text: a client checks a link before it opens one), ``sources`` the graph's sources, ``modified`` when the graph last changed the rule. A field the graph does not fill is ""."""

    _NESTED: ClassVar[dict[str, type]] = {"community": CommunityStanding}

    _REQUIRED: ClassVar[frozenset[str]] = frozenset({"identifier"})

    identifier: str = ""
    tier: Literal["verified", "community"] | str = 'verified'
    category: str = ''
    kind: str = ''
    description: str = ''
    references: tuple[str, ...] = ()
    ecosystem: str = ''
    package: str = ''
    version: str = ''
    fixed_version: str = ''
    owasp: str = ''
    tool: str = ''
    arg_shape: str = ''
    file_category: str = ''
    ioc_type: str = ''
    source_id: str = ''
    skill: str = ''
    skill_version: str = ''
    danger_shape: str = ''
    sources: tuple[str, ...] = ()
    contributor: str = ''
    modified: str = ''
    name: str = ''
    severity: str = ''
    advisory_id: str = ''
    community: Optional[CommunityStanding] = None
    extra: Mapping[str, object] = field(default_factory=dict)


__all__ = ["CommunityStanding", "CommunityStats", "GraphCount", "GraphPage", "GraphRow", "GraphSyncProgress", "LookupSource", "ThreatMatch", "ThreatRule", "ThreatStatus", "TierProgress"]
