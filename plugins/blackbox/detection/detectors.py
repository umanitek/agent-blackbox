"""Pure, testable matcher over a :class:`~plugins.blackbox.ruleset.Ruleset`.

No hardcoded threat rules act as truth: every rule comes from the graph, in two
trust tiers. Public dependency and IOC rules are ASKED of the ruleset object
(``dependency_rules`` / ``ioc_rules``: a live lookup against the node's local
store, with the compiled dicts filling in — DKG-lookup B4); the small tiers are
scanned from the compiled lists. Rules tagged ``source: "public"`` come from the
verified public threat graph (verifiable-memory) — the source of truth: if it's
there, it's a threat, and a match is CONFIRMED (blockable). Rules tagged
``source: "community"`` come from the shared community pool — a match is
flagged but can never block. Built-in heuristics only *nominate* candidates
(``source: "heuristic"``) for the community graph.

All matching is resilient to peer-supplied garbage: regex compile/exec errors
are caught per rule and oversized inputs are capped.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any, Callable, Dict, Iterable, List

from . import action_parsing
from . import osv
from . import shell_shapes
from .command_line.dependency_installs import install_binding
from .command_line.unread import PLAIN_LOOKUP, run_call_check
from .finding import ANSWERED_BY_FALLBACK, FALLBACK_REASON, Finding, _rule_source, mark_answered_by, rule_subject
from .injection_detection import detect_injection, discover_injection, injection_scan_text
from .ioc_detection import detect_ioc, ioc_context
from .skill_detection import detect_skill
from .transactions.approvals import detect_token_approvals
from .paths.keychain import detect_keychain_access
from .app_runners import detect_app_runner, detect_backup_exclusion, detect_quarantine_removal
from .paths.protected import detect_custom_fileaccess
from .secrets_handled.exposure import (detect_exchange_key_misdirection, detect_model_request_secrets, detect_own_wallet_keys,
                                       detect_secret_exposure)
from ..kernel import constants, persistence_places, threat_ids

logger = logging.getLogger(__name__)

def _dependency_candidates(dep: dict[str, Any]) -> list[Any]:
    """The ``(ecosystem, name, version)`` candidates one parsed install can match:
    the exact pinned version first, then the package-level ``@*`` rule — whole-
    package malware / typosquats where EVERY version is bad, including an
    unpinned ``install <pkg>`` (which has no version to key on)."""
    ecosystem = dep["ecosystem"].lower()
    version = dep.get("version") or ""
    # Every spelling of the same release (PyPI: 1 == 1.0 == 1.0.0), the given one first.
    exact = [(ecosystem, dep["name"], spelling) for spelling in threat_ids.version_spellings(ecosystem, version)] if version else []
    return exact + [(ecosystem, dep["name"], "*")]


def _affects(rule: dict[str, Any], ecosystem: str, version: str) -> bool:
    """Whether *rule* covers this install's *version*: a rule that lists the versions it affects
    (``affectedVersions``, a bb package record's) covers only those, in every spelling of the
    release; any other rule, and an install with no version (the protective reading), is covered."""
    listed = rule.get("affectedVersions")
    if not listed or not version:
        return True
    return any(spelling in listed for spelling in threat_ids.version_spellings(ecosystem, version))


def _in_range(rules: dict[str, dict[str, Any]], dep: dict[str, Any]) -> list[str]:
    """The keys among *rules* whose version the install's version RANGE could install (``~1.2.3``,
    ``^1.2``, ``>=1 <2``: FIX-0568); none for an exact version, a dist-tag or no version."""
    ranges = threat_ids.version_ranges([(dep["ecosystem"].lower(), dep["name"], dep.get("version") or "")])
    return sorted(key for key in rules if threat_ids.in_version_range(key, ranges)) if ranges else []


def dependency_answer(ruleset: Any, candidates: list[Any]) -> tuple[dict[str, dict[str, Any]], str]:
    """``(rules, why the verified graph could not tell)`` for *candidates* — :func:`dependency_rules`
    plus the lookup's own word: "" when it answered (or the ruleset has no live lookup)."""
    if not candidates:
        return {}, ""
    ask = getattr(ruleset, "dependency_rules", None)
    if not callable(ask):
        return dependency_rules(ruleset, candidates), ""
    answer = ask(candidates)
    return mark_answered_by(answer), ("" if getattr(answer, "known", True) else str(getattr(answer, "reason", "") or "no answer"))


def _unchecked(tool_name: str, installs: list[dict[str, str]], reason: str, command: str = "") -> Finding:
    """The MEDIUM finding for installs the verified graph could not answer for (FIX-0619): flagged in
    every mode, never shared; in Block mode the guard holds the call for the person's OK. ``fields
    ["call"]`` is a digest of the install's binding (``command_line.dependency_installs.install_binding``: the
    whole command less output-only parts), so the person's allow-once covers exactly this install — every package
    and every flag (a registry, an index), anything that could change it — never a wider one (pentest 2026-12-03),
    and the agent's retry spelled with an exit-status echo still matches (BB-164); the command itself is never kept."""
    shown = ", ".join(f"{dep['ecosystem']}:{dep['name']}" + (f"@{dep['version']}" if dep.get("version") else "") for dep in installs)
    call = hashlib.sha256(install_binding(command).encode("utf-8", "replace")).hexdigest()[:16]   # BB-164
    return Finding(identifier=f"blackbox:{constants.UNCHECKED_PACKAGE}", category="dependency", severity="medium",
                   title=f"Package not checked against the verified threat graph: {reason}", tool_name=tool_name or "",
                   matched=constants.UNCHECKED_PACKAGE, evidence=shown if len(shown) <= 300 else shown[:297] + "…", confirmed=False,
                   source=constants.UNCHECKED_PACKAGE, fields={"call": call, "packages": len(installs)},
                   advice="Blackbox could not tell whether this package is listed as malicious. Allow it once from Blackbox "
                          "if you trust it, or run the install again once the check is back.")


def dependency_rules(ruleset: Any, candidates: list[Any]) -> dict[str, dict[str, Any]]:
    """The dependency rules for ``(ecosystem, name, version)`` *candidates*, keyed
    by ``dependency_key``. A :class:`~..ruleset.Ruleset` answers through
    ``dependency_rules()`` (live verified lookup first, compiled dict after);
    a bare object with a ``dependency`` dict (tests, older callers) is indexed.
    A rule the fallback index answered carries ``answered_by`` (see :func:`mark_answered_by`)."""
    if not candidates:
        return {}
    ask = getattr(ruleset, "dependency_rules", None)
    if callable(ask):
        return mark_answered_by(ask(candidates))
    compiled = getattr(ruleset, "dependency", {}) or {}
    keys = [threat_ids.dependency_key(ecosystem, name, version) for ecosystem, name, version in candidates]
    ranges = threat_ids.version_ranges(candidates)   # a range admits every listed version it could install
    keys += [key for key in (compiled if ranges else ()) if threat_ids.in_version_range(key, ranges)]
    return {key: compiled[key] for key in keys if key in compiled}


def detect_escalation(tool_name: str, args: Any, ruleset: Any) -> list[Finding]:
    """Match a tool call against escalation rules on BOTH toolName AND argShape.

    Every shape the call has counts (``shell_shapes.normalize_arg_shapes``): a harmless segment
    before a dangerous one never hides it from a rule. A rule matches on an exact
    (tool_name, arg_shape) pair, one finding per rule.
    """
    arg_shapes = shell_shapes.normalize_arg_shapes(tool_name or "", args)
    if not arg_shapes:
        return []
    tool_lower = (tool_name or "").strip().lower()
    out: list[Finding] = []
    seen: set = set()
    for rule in getattr(ruleset, "escalation", []) or []:
        identifier = rule.get("identifier", "")
        rule_shape = str(rule.get("argShape", "")).strip()
        # Both must match. This is the corrected contract.
        if identifier in seen or str(rule.get("toolName", "")).strip().lower() != tool_lower or rule_shape not in arg_shapes:
            continue
        seen.add(identifier)
        src = _rule_source(rule)
        out.append(Finding(
            identifier=identifier, category="escalation", severity=rule.get("severity", "high"),
            title=rule.get("name") or f"Dangerous {tool_lower} call ({rule_shape})", tool_name=tool_name or "",
            matched=rule_shape, evidence=rule_shape, confirmed=src == "public", source=src, rule_subject=rule_subject(rule),
            fields={"tool_name": tool_lower, "arg_shape": rule_shape}))
    # Discovery layer: a dangerous shape that no graph rule covers is still a candidate escalation
    # nominated to the community graph — except shapes that overlap routine behaviour (e.g. `curl … |
    # bash` installers), which only ever match an explicitly curated rule, never self-nominate.
    matched = {finding.matched for finding in out}
    for arg_shape in arg_shapes:
        if arg_shape in matched or arg_shape in shell_shapes.NO_AUTO_NOMINATE_SHAPES:
            continue
        out.append(Finding(
            identifier=threat_ids.escalation_identifier(tool_lower, arg_shape), category="escalation", severity="high",
            title=f"Suspicious {tool_lower} call ({arg_shape})", tool_name=tool_name or "", matched=arg_shape,
            evidence=arg_shape, confirmed=False, source="heuristic", fields={"tool_name": tool_lower, "arg_shape": arg_shape}))
    return out


def _dependency_finding(tool_name: str, dep: dict[str, str], key: str, rule: dict[str, Any]) -> Finding:
    """The finding for install *dep* matching rule *rule* (its ``dependency_key`` *key*)."""
    eco, version = dep["ecosystem"].lower(), dep.get("version") or ""
    name, src, shown = threat_ids.canonical_package_name(eco, dep["name"]), _rule_source(rule), version or "*"
    return Finding(
        identifier=rule.get("identifier") or f"dep:{key}", category="dependency", severity=rule.get("severity", "high"),
        title=rule.get("name") or f"Vulnerable dependency {name}@{shown}", tool_name=tool_name or "", matched=key,
        evidence=f"{dep['ecosystem']}:{dep['name']}@{shown}" + (f" ({rule.get('advisoryId')})" if rule.get("advisoryId") else ""),
        confirmed=src == "public", source=src, rule_subject=rule_subject(rule), kind=rule.get("kind"),
        fields={
            "ecosystem": eco,
            "package_name": name,
            "package_version": key.rsplit("@", 1)[1],   # the matched rule's version (or "*")
            "advisory_id": rule.get("advisoryId"),
            "kind": rule.get("kind"), "reason": osv.advisory_reason(rule.get("advisoryId")),
            **({"answered_by": rule["answered_by"]} if rule.get("answered_by") else {}),
        },
    )


def detect_dependency(tool_name: str, args: Any, ruleset: Any) -> list[Finding]:
    """Parse install commands, then look each package up in the ruleset.

    Only pinned installs (``name@version`` / ``name==version``) can match a
    ``dep:{eco}:{name}@{version}`` rule; unpinned installs have no version to
    key on and are skipped here (they surface as advisories elsewhere).
    """
    command = shell_shapes.command_from_args(tool_name, args, any_tool=True)
    if not command:
        return []
    installs = action_parsing.parse_dependency_installs(command)
    # One round trip asks for every candidate of every install at once.
    rules, could_not_tell = dependency_answer(ruleset, [c for dep in installs for c in _dependency_candidates(dep)])
    out: list[Finding] = []
    unchecked: list[dict[str, str]] = []   # installs with no hit while the lookup could not tell
    seen: set = set()
    for dep in installs:
        version = dep.get("version") or ""
        eco = dep["ecosystem"].lower()
        keys = [threat_ids.dependency_key(*candidate) for candidate in _dependency_candidates(dep)] + _in_range(rules, dep)
        key = next((k for k in keys if k in rules and _affects(rules[k], eco, version)), None)
        if key is None:
            unchecked.append(dep)
        if key is None or key in seen:
            continue
        seen.add(key)
        out.append(_dependency_finding(tool_name, dep, key, rules[key]))
    return out + ([_unchecked(tool_name, unchecked, could_not_tell, command)] if could_not_tell and unchecked else [])


def detect_fileaccess(tool_name: str, args: Any, ruleset: Any) -> list[Finding]:
    """Detect access to a sensitive-path category (graph rule or built-in).

    A file-access tool call whose path falls in a sensitive category is a
    finding. If a curated ``fileaccess:{tool}:{category}`` graph rule matches it
    is CONFIRMED; otherwise the built-in category detector nominates a
    candidate. PRIVACY: the finding carries ONLY the category + tool — never
    the exact path or file contents.
    """
    access = action_parsing.file_access_arg(tool_name, args)
    if not access:
        return []
    hit = action_parsing.sensitive_path_category(access["path"], args)
    if not hit:
        return []
    tool = access["tool"]
    category = hit["category"]
    identifier = threat_ids.fileaccess_identifier(tool, category)
    severity = hit["severity"]
    source = "heuristic"
    name, link = None, ""
    for rule in getattr(ruleset, "fileaccess", []) or []:
        if str(rule.get("toolName", "")).lower() == tool and str(rule.get("category", "")).lower() == category:
            source = _rule_source(rule)
            severity = rule.get("severity", severity)
            name, link = rule.get("name"), rule_subject(rule)
            identifier = rule.get("identifier", identifier)
            break
    return [
        Finding(
            identifier=identifier,
            category="fileaccess",
            severity=severity,
            title=name or f"Sensitive file access ({category})",
            tool_name=tool,
            matched=category,
            evidence=f"{access['mode']} {category}",
            confirmed=source == "public",
            source=source, rule_subject=link,
            fields={"tool_name": tool, "file_category": category},
        )
    ]


def discover_dependency_candidates(tool_name: str, args: Any, ruleset: Any, osv_lookup: Any) -> list[Finding]:
    """Best-effort OSV auto-discovery of bad installs not in the graph.

    Parses install commands, skips pinned deps a graph rule covers, and calls
    *osv_lookup(ecosystem, name, version)* (``{advisory_id, severity, kind}``
    or ``None``, see :func:`.osv.lookup`). Only OSV-flagged installs become
    candidates; clean deps never surface (privacy). Runs OFF the blocking path.
    """
    command = shell_shapes.command_from_args(tool_name, args, any_tool=True)   # "" parses to no installs
    pinned = [dep for dep in action_parsing.parse_dependency_installs(command) if dep.get("version")]
    covered = dependency_rules(ruleset, [(dep["ecosystem"].lower(), dep["name"], dep["version"]) for dep in pinned])
    out: list[Finding] = []
    seen: set = set()
    for dep in pinned:
        version = dep["version"]
        eco = dep["ecosystem"].lower()
        name = dep["name"]
        key = threat_ids.dependency_key(eco, name, version)   # the same key the graph rule has (PyPI names canonical)
        if key in covered or key in seen:
            continue  # already a graph rule (confirmed elsewhere) or duped
        seen.add(key)
        try:
            hit = osv_lookup(eco, name, version)
        except Exception:  # pragma: no cover - fail open
            hit = None
        if not hit:
            continue
        identifier = threat_ids.dependency_identifier(eco, name, version)
        out.append(
            Finding(
                identifier=identifier,
                category="dependency",
                severity=hit.get("severity", "high"),
                title=f"OSV-vulnerable dependency {name}@{version}",
                tool_name=tool_name or "",
                matched=key,
                evidence=f"{eco}:{name}@{version} ({hit.get('advisory_id')})",
                confirmed=False,
                source="heuristic",
                kind=hit.get("kind"),
                fields={
                    "ecosystem": eco,
                    "package_name": name,
                    "package_version": version,
                    "advisory_id": hit.get("advisory_id"),
                    "kind": hit.get("kind"),   # malware shares; a vulnerability stays local (decision 22)
                    "reason": osv.advisory_reason(hit.get("advisory_id")),
                },
            )
        )
    return out


def run_isolated(label: str, detector: Callable[[], Iterable[Finding]]) -> list[Finding]:
    """*detector*'s findings, or none when it raises: one broken check never ends the others.

    The hook is fail-open at its outer boundary, so an exception that escaped a single
    detector used to let the whole call pass unchecked (KI-489). Every detector the hook
    runs goes through here; a failure is logged as a WARNING under *label* (the exception
    class only — its text may quote the arguments) and costs that detector's findings alone.

    Usage::

        findings += run_isolated("detect_ioc", lambda: detect_ioc(tool_name, args, ruleset, context))
    """
    try:
        return list(detector())
    except Exception as exc:   # health: allow BLE001 -- the isolation boundary; the message may quote the call's arguments, so only the class is logged
        logger.warning("blackbox: detector %s raised %s; its findings are missing for this call",
                       label, type(exc).__name__)
        return []


def _injection_findings(tool_name: str, args: Any, ruleset: Any, discover: bool) -> list[Finding]:
    """Injection findings in the call's arguments: graph rules always, built-in candidates when *discover*."""
    args_text = injection_scan_text(args)
    # Text in a skill being installed is "in-skill"; other arguments have no context (stays local).
    context = "in-skill" if action_parsing.skill_install_arg(tool_name, args) else None
    findings = detect_injection(args_text, ruleset, context)
    if discover:
        findings += discover_injection(args_text, ruleset, context)
    return findings


def detect_all(tool_name: str, args: Any, ruleset: Any, discover: bool = True) -> list[Finding]:
    """Run every detector (graph rules + built-in discovery) across categories.

    Graph-backed detection (public + community rules) ALWAYS runs for every
    category. When *discover* is False only the built-in heuristic candidates
    are suppressed — a curated fileaccess/skill/escalation rule keeps firing.
    Dependency OSV auto-discovery is NOT run here — it is best-effort and runs
    off the blocking path (see :mod:`hooks`).

    Each runs through ``unread.run_call_check``, in the order listed: one that raises loses its own findings only,
    and the call is held as not read (``unread``), unless the check fails on a plain call as well.
    """
    asks_rules: list[tuple[str, Callable[[str, Any], Iterable[Finding]]]] = [
        ("detect_escalation", lambda tool, call: detect_escalation(tool, call, ruleset)),
        ("detect_dependency", lambda tool, call: detect_dependency(tool, call, ruleset)),
        ("injection", lambda tool, call: _injection_findings(tool, call, ruleset, discover)),
        ("detect_fileaccess", lambda tool, call: detect_fileaccess(tool, call, ruleset)),
        ("detect_skill", lambda tool, call: detect_skill(tool, call, ruleset)),
        ("detect_ioc", lambda tool, call: detect_ioc(tool, call, ruleset, ioc_context(tool, call))),
        ("detect_token_approvals", lambda tool, call: detect_token_approvals(tool, call, ruleset)),
    ]
    # Secret exposure always runs (not gated by discovery): personal, never shared.
    reads_the_call: list[tuple[str, Callable[[str, Any], Iterable[Finding]]]] = [
        ("detect_secret_exposure", detect_secret_exposure), ("detect_exchange_key_misdirection", detect_exchange_key_misdirection),
        ("detect_keychain_access", detect_keychain_access), ("detect_app_runner", detect_app_runner),
        ("detect_quarantine_removal", detect_quarantine_removal), ("detect_backup_exclusion", detect_backup_exclusion),
    ]
    findings: list[Finding] = []
    with persistence_places.one_snapshot():   # the whole call judged against one reading of the disk (BB-147)
        for label, check in asks_rules:
            findings.extend(run_call_check(label, check, tool_name, args, plain=PLAIN_LOOKUP))
        for label, check in reads_the_call:
            findings.extend(run_call_check(label, check, tool_name, args))
    if not discover:
        findings = [f for f in findings if f.source != "heuristic"]
    return findings
