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
from . import key_names
from . import osv
from . import shell_shapes
from .command_line.dependency_installs import install_binding
from .command_line.unread import PLAIN_LOOKUP, run_call_check
from .finding import ANSWERED_BY_FALLBACK, FALLBACK_REASON, Finding, _rule_source, mark_answered_by, rule_subject
from .injection_detection import detect_injection, discover_injection, injection_scan_text
from .ioc_detection import detect_ioc, ioc_context
from .script_files import FILE_TOOLS
from .skill_detection import detect_skill
from .transactions.approvals import detect_token_approvals
from .paths.keychain import detect_keychain_access
from .app_runners import detect_app_runner, detect_backup_exclusion, detect_quarantine_removal
from .paths.protected import detect_custom_fileaccess
from .secrets_handled.exposure import (detect_exchange_key_misdirection, detect_model_request_secrets, detect_own_wallet_keys,
                                       detect_secret_exposure)
from ..kernel import constants, persistence_places, threat_ids

logger = logging.getLogger(__name__)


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


#: How many listed versions of one package a finding names.
VERSIONS_SHOWN = 5


def _version_unknown(tool_name: str, installs: list[dict[str, str]], rules: dict[str, dict[str, Any]]) -> list[Finding]:
    """The one MEDIUM finding for the *installs* whose version can not be told and could be a listed one (BB-315), or
    none. It only flags, in every mode: well-known packages have a bad version in their past, and no check sees which
    version a package manager fetches. An exact version is judged by its own rule."""
    shown = []
    for dep in installs:
        listed = threat_ids.package_rules.possible(rules, dep["ecosystem"].lower(), dep["name"], dep.get("version") or "")
        if listed:
            more = f" and {len(listed) - VERSIONS_SHOWN} more" if len(listed) > VERSIONS_SHOWN else ""
            asked = f"@{dep['version']}" if dep.get("version") else ""
            shown.append(f"{dep['ecosystem']}:{dep['name']}{asked} (listed: {', '.join(listed[:VERSIONS_SHOWN])}{more})")
    evidence, unknown = ", ".join(shown), threat_ids.package_rules.VERSION_UNKNOWN
    return [Finding(identifier=f"blackbox:{unknown}", category="dependency", severity="medium",
                    title="This package has known-bad versions, and Blackbox can not tell which version would be installed",
                    tool_name=tool_name or "", matched=unknown, source=unknown, confirmed=False,
                    evidence=evidence if len(evidence) <= 300 else evidence[:297] + "…", fields={"packages": len(shown)},
                    advice="Name an exact version that is not listed.")] if shown else []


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
    keys += threat_ids.keys_in_ranges(compiled, ranges)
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

    A pinned install (``name@version`` / ``name==version``) is matched by that version's rule and the whole
    package's. One whose version can not be told is matched by the whole package's, and flagged when any
    version of it is listed (:func:`_version_unknown`).
    """
    command = shell_shapes.command_from_args(tool_name, args, any_tool=True)
    if not command:
        return []
    installs = action_parsing.parse_dependency_installs(command)
    named = [(dep["ecosystem"].lower(), dep["name"], dep.get("version") or "") for dep in installs]
    # One round trip asks for every candidate of every install at once.
    rules, could_not_tell = dependency_answer(ruleset, [c for one in named for c in threat_ids.package_rules.asked(*one)])
    out: list[Finding] = []
    for keys in threat_ids.package_rules.judged(rules, named, in_command=True):
        first, *others = [_dependency_finding(tool_name, installs[index], key, rules[key]) for key, index in keys.items()]
        first.others = others
        out.append(first)
    # Every install, a listed one too: whether its rule blocks is the guard's to say, and only that lifts the hold.
    return out + _version_unknown(tool_name, installs, rules) + ([_unchecked(tool_name, installs, could_not_tell, command)] if could_not_tell and installs else [])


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
    pinned = [{**dep, "version": threat_ids.versions.canonical(dep["ecosystem"], dep["version"])}   # asked and reported so
              for dep in action_parsing.parse_dependency_installs(command) if dep.get("version")]
    covered = dependency_rules(ruleset, [(dep["ecosystem"].lower(), dep["name"], dep["version"]) for dep in pinned])
    out: list[Finding] = []
    seen: set = set()
    for dep in pinned:
        eco, name, version = dep["ecosystem"].lower(), dep["name"], dep["version"]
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
    written = context is None and tool_name.strip().lower() in FILE_TOOLS   # a file's text, which this call does not run
    names = context is None and not written and key_names.mentions(args_text)   # a credential variable's name (BB-394)
    findings: list[Finding] = []
    if names and tool_name.strip().lower() in shell_shapes.SHELL_TOOLS:
        document = key_names.document_text(shell_shapes.whole_command_from_args(tool_name, args))
        if document:   # a document a shell writes reads as one a file tool writes; the rest of the call names nothing it reads
            findings = detect_injection(document, ruleset, context, written=True)
            args_text = args_text.replace(document, "")
    names_only = names and (bool(findings) or not key_names.mentions(args_text) or key_names.only_names(tool_name, args))
    known = {finding.identifier for finding in findings}
    findings += [finding for finding in detect_injection(args_text, ruleset, context, written=written, names_only=names_only)
                 if finding.identifier not in known]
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
