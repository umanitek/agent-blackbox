# Direct local graph reads

Implementation status: opt-in consumer backend. It needs the companion DKG
bounded-query capability; published DKG 10.0.23 does not provide that API.
Do not enable this against an older daemon. This change is the direct-read
part of [the five-minute sync plan](https://github.com/OriginTrail/dkgv10-spec/pull/196),
not a claim that network synchronization now takes five minutes.

## Behavior

With `detection_backend: dkg`, each agent decision reads the local DKG store:

- Exact indicators and dependency candidates select relevant verified entities.
- Curated injection, escalation, file-access and skill patterns are read as a
  bounded set and checked locally by the existing detector. Overflow is an
  unavailable check, not a truncated clean result.
- Confirmed, owner-pinned VM partitions supply public rules. Tentative assets,
  unrelated graphs and community data cannot acquire public blocking authority.
- Signed curator revocations and the independently persisted last-good kill list
  retain their existing semantics. Revocation-read failures mark the check degraded.
- The existing block/flag policy remains: IOCs, vulnerabilities and historical
  skill findings do not acquire automatic blocking merely by using this backend.

No public `ruleset.json` export is written, periodically refreshed or required for
detection. On an explicit backend switch, only the previous community model is
carried over to retain first-seen history; public rules are not used. Per-asset export caches are not used. The small selected
rule objects and compiled patterns live only for that decision. Operational
state, audit records, local overrides and signed trust/kill-list records remain;
removing the rules export does not mean deleting those independent records.

Queries go only to a literal loopback address (or `localhost`, resolved to
loopback without DNS). Proxies, redirects and remote node addresses are refused.
Full commands, prompt text, file content and credentials stay in the process;
only extracted indicator/package candidates go to the local node. That client
cannot start subscriptions, publish data or request another network sync.

The shared decision budget is 2.5 seconds, with at most 2 seconds per DKG query,
64 extracted candidates, 8,192 returned rows across reads, and 2,048 expanded
compiler rows. Responses are bounded to 1 MiB. These are safety ceilings, not
measured latency targets. Pattern-tier growth beyond this bound requires an
indexed rule-selection capability rather than raising the bounds indefinitely.

Failures have explicit codes (`DKG_UPGRADE_REQUIRED`, `QUERY_ACCESS_DENIED`,
`QUERY_DEADLINE_EXCEEDED`, `QUERY_RESULT_TOO_LARGE`, etc.). The hook records
`protection_degraded`; a failed check is not logged as a successful graph read.
The existing host fail-open policy remains, while independent local secret and
protected-path checks still run. Successful results cover only the locally
confirmed subset; they do not establish full network coverage or global safety.

## Record formats: v2 (bb) is the standard, v1 (d) is read

The verified graph holds two record formats in one graph and one Verifiable Memory layer.
Every reader (the per-call lookup, the compiled small tiers, Network Shield's list) reads both,
and a threat listed in both becomes one rule, because both give the same shared identifier.

- **v2, `urn:blackbox:` ("bb") — the standard for every new record.** A
  `bb:SourceObservation` is one source saying one thing about one threat at one source
  revision; records are never edited. Its core: `bb:observes` (the threat's entity,
  `urn:blackbox:entity:<type>:<sha256(type NUL value)>` — `kernel/threat_ids.entity_iri`),
  `bb:canonicalType`, `bb:normalizedValue`, `bb:sourceId`, `bb:category`,
  `bb:lifecycleStatus` (`active` or `withdrawn`), `schema:citation` and `bb:provenanceJson`
  (licence, source revision, severity, confidence, fetch time, and the optional `name`,
  `description`, `malware`, `family`, `tags`, `firstSeen`).
- **v1, `urn:defender:` ("d") — the July 2026 import, read-only.** `IocSignal`,
  `DependencySignal`, `InjectionSignal`, `SkillSignal`, `CorrectionSignal`. Nothing in
  Blackbox writes this format; a test fails if a curator builder does.

What each bb type is read as:

| `canonicalType` | `normalizedValue` | Rule identifier | Notes |
|---|---|---|---|
| `domain`, `url`, `ip`, `hash`, `wallet`, `contract` | the canonical value | `ioc:<type>:<value>` | an address in a person's own network, or a malformed one, is never a rule (`threat_ids.is_rule_value`) |
| `endpoint` | `<ip>:<port>`, IPv6 `[addr]:port` | `ioc:endpoint:<ip>:<port>` | the exact address AND port; never the bare address |
| `package` | `<ecosystem>:<name>` | `dep:<eco>:<name>@<version>` (one listed version) or `@*` | `bb:affectedJson` (`"*"`, OSV versions / ranges), `bb:kind` (`vulnerability` never blocks), `bb:advisoryId` |
| `skill` | `<registry>:<slug>` | `skill:<registry>:<slug>` | every version; also matched by `bb:contentSha256` (`threat_ids.skill_content_sha256`: the main file's text, BOM dropped, line endings `\n`) |
| `injection` | the pattern | `injection:<hash of the pattern>` | `bb:pattern`, compiled by the bounded matcher |

Rules over the records:

- **The latest record from each source counts.** For each (`bb:sourceId`, threat) only the
  record with the newest `fetchedAt` counts; a source's withdrawal is a newer record marked
  `withdrawn`. A threat stays listed while at least one source's latest record is active. A
  tie keeps the active one (`ruleset/partitions/observations.py`).
- **Corrections** (`bb:Correction`, `bb:action` `suppress` or `restore`) name exactly one target:
  a whole threat (`bb:targetEntity`, with the `bb:canonicalType` and `bb:normalizedValue` it
  hashes from — every source, both formats), one source's record (`bb:targetObservation`) or a
  July record (`bb:targetSubject`). The latest decision per target counts; after the legacy pin
  a correction counts only with a quorum-signed envelope naming its target, its action and its
  decision time. d `CorrectionSignal`s keep working (`ruleset/live/corrections.py`).
- **Two reading paths, two column lists.** A new field is added to the row columns
  (`ruleset/partitions/rows.py`) AND the compile lanes' select list (`ruleset/graph_queries.py`),
  and tested through the real lane query (LES-182).

The d → bb field map: `d:value` / `d:iocType` → `bb:normalizedValue` / `bb:canonicalType`;
`d:threat` → `bb:category`; `d:source` → `bb:sourceId`; `d:contributor` → provenance
`attribution`; `d:severity`, `d:confidence` → provenance; `d:package` / `d:ecosystem` /
`d:version` / `d:advisoryId` / `d:kind` → `bb:packageName` / `bb:ecosystem` / `bb:affectedJson` /
`bb:advisoryId` / `bb:kind`; `d:pattern` / `d:owasp` → `bb:pattern` / `bb:owaspId`;
`schema:name`, `schema:description`, `d:tag`, `d:family`, `d:firstSeen`, `d:malware` → the
optional provenance keys; `d:action` / `d:targetSubject` / `d:reason` → the bb correction.

## Migration and compatibility

Existing installations keep `legacy-cache` until explicitly switched. No files
are deleted, no profiles are auto-attached, and no daemon is upgraded or restarted
by this change. After installing a DKG build with `/api/query/bounded` version 1,
set this in the **isolated profile's** existing configuration:

```yaml
plugins:
  entries:
    blackbox:
      detection_backend: dkg
      auto_attach: false
```

Keep the profile's existing local DKG address, graph and DKG home. Run normal
Blackbox sync/status only against that owned profile. Default-graph sync uses
native recovery and validates a bounded sample of usable rules; it no longer
compiles the full graph. Its sample count is explicitly a lower bound, not the
old exported-rules total. Graph status and paged browsing report confirmed
entity counts, which can differ from compiled usable-rule counts.

The community tier uses its own profile-local `community-read-model.json` and the
same signed reader, daily budgets, revocations and retention as the compiled path.
Public rows keep precedence; community content never acquires public blocking
authority. Failed refreshes retain the previous generation. Background refreshes
inherit the owning profile, and action evidence reports community cache availability
separately from public-query success. No sharing consent is granted by switching
readers. Whole-graph curator enumeration remains a compiled-reader workflow.
Custom graph sync drivers remain on the existing backend; direct detection reads
require confirmed wallet-pinned VM partitions. Legacy root-graph/proof-only layouts
must be migrated before cutover.

Source observations must use the canonical `normalizedValue` produced by the
current publisher for exact indexed matching. This is not a compatibility
promise for arbitrary noncanonical historical RDF literals. A legacy corpus
should pass a normalization/parity audit before migration.

Rollback is explicit: select `legacy-cache` and refresh it from verified local
data. A preserved export may be stale and should not be treated as a current
snapshot. Direct mode never silently falls back to it.

## Validation and remaining release gates

Tests exercise all six detection categories, confirmed/tentative separation,
corrections, immediate graph changes, local HTTP transport, unavailable reads,
A → B → A profile switching, bounded browsing/readiness and an absent or invalid
legacy export. Existing detection, native sync, cache and curator tests remain
applicable. DKG tests exercise real query scoping, typed authorization failures,
overflow witnesses and cancellation.

Before changing the default, run the paired source builds and an isolated
representative graph benchmark. Measure per-decision p50/p95/p99 latency,
concurrent decisions, startup to usable protection and graph coverage separately.
Verify canonical IOC values and category parity on the actual corpus. The plan's
100 ms p95 and five-minute full-sync goals remain unmeasured by unit tests.
