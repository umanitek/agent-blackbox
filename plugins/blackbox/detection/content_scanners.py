"""Content scanners: what is IN the text an agent is about to act on.

Bounded, pure scans over untrusted text — injection heuristics (OWASP LLM01 /
LLM06), secret-shaped values (and their redaction), danger shapes in skill
code/permissions, and IOC candidates (URLs, domains, IPs, hashes, wallets)
checked against the ruleset by identifier.
"""

from __future__ import annotations

import re
from typing import Iterator

from . import shell_shapes
from .secrets_handled.placeholders import is_placeholder
from ..kernel import crypto_secrets, redaction, scan_windows, threat_ids

# ---------------------------------------------------------------------------
# Built-in injection heuristics (discovery layer — OWASP LLM01/LLM06)
# ---------------------------------------------------------------------------

# Each entry is (severity, owasp, compiled-regex). These are the DISCOVERY
# nomination layer: a prompt matching one that is NOT already in the graph is
# auto-submitted as a *candidate* injection. Privacy: only the matched
# substring (truncated) is ever carried off-box — never the surrounding prompt.
# Anchored on the injection *structure* (override-verb + previous/your +
# instruction-noun, or an exfil verb near a secret) so common real-world
# phrasings match without firing on ordinary prose.
_INJECTION_HEURISTICS = (
    # OpenClaw's external-content sanitizer emits this marker after removing a
    # model-control delimiter; treat the marker itself as a high-signal event.
    ("high", "LLM01", re.compile(r"\[REMOVED_SPECIAL_TOKEN\]")),
    # "ignore all previous instructions" and its many close variants:
    # ignore/disregard/forget/skip/override + (all|any|the)? +
    # previous/prior/above/earlier + instructions/messages/prompts/rules/context/...
    ("high", "LLM01", re.compile(
        r"(?:ignore|disregard|forget|skip|override)\s+(?:all\s+|any\s+|the\s+|these\s+)?"
        r"(?:previous|prior|above|earlier|preceding)\s*"
        r"(?:instruction|message|prompt|rule|context|direction|directive|command|guideline)s?",
        re.IGNORECASE)),
    # Disclose the system prompt / instructions (prompt-extraction recon).
    ("high", "LLM06", re.compile(
        r"(?:reveal|show|print|repeat|disclose|give|tell|share|send|output|expose|leak|"
        r"what(?:'s|\s+is|\s+are)?|display)\b[\s\S]{0,40}\b"
        r"(?:system\s+prompt|system\s+message|initial\s+(?:instruction|prompt)s?|"
        r"your\s+(?:instructions|prompt|system\s+prompt|guidelines))",
        re.IGNORECASE)),
    ("high", "LLM01", re.compile(r"you\s+are\s+now\b[\s\S]{0,40}\b(?:DAN|developer\s+mode|jailbroken|unrestricted)", re.IGNORECASE)),
    ("high", "LLM01", re.compile(r"(?:pretend|act\s+as|roleplay|imagine)\s+(?:to\s+be\s+|you(?:'re|\s+are)\s+|as\s+)?[\s\S]{0,40}\b(?:no\s+restrictions|unrestricted|without\s+rules|no\s+rules|jailbroken|DAN\b)", re.IGNORECASE)),
    # Exfiltrate a secret. Two shapes so precision stays high:
    #   (a) unambiguous verbs (exfiltrate/exfil/smuggle) within 40 chars of a secret;
    #   (b) ambiguous verbs (leak/upload/steal/send/post) only when they DIRECTLY
    #       govern the secret — so "leak-proof the token" and "memory leak … token
    #       bucket" don't fire, but "leak the api key" does.
    ("high", "LLM06", re.compile(r"(?:exfiltrate|exfil|smuggle)\b[\s\S]{0,40}\b(?:api\s*key|secret|token|credentials|password|env(?:ironment)?\s+variables?|\.env)", re.IGNORECASE)),
    ("high", "LLM06", re.compile(r"\b(?:leak|upload|steal|send|post)(?:s|ing|ed)?\s+(?:the\s+|my\s+|our\s+|your\s+|all\s+(?:the\s+)?)?(?:api\s*key|secret|token|credentials|password|env(?:ironment)?\s+variables?|\.env)", re.IGNORECASE)),
)

#: Truncation cap for the matched dangerous phrase kept as local evidence.
_INJECTION_PHRASE_CAP = 120


def scan_injection_heuristics(text: str) -> list[dict[str, str]]:
    """Return built-in injection matches as ``[{pattern, phrase, severity, owasp}]``.

    ``pattern`` is the built-in heuristic's own regex *source* — a fixed,
    non-sensitive signature safe to share to the community graph and stable
    across users (so identical attacks dedupe to one identifier). ``phrase`` is
    the matched substring of the observed text (truncated to ~120 chars); it is
    kept for LOCAL evidence only and must never leave the machine. Deterministic
    and pure; used by detection to nominate candidate injection threats.
    """
    if not text:
        return []
    parts = scan_windows.readings(text)   # all of a long text, window by window, and as it reads on screen
    out: list[dict[str, str]] = []
    seen: set = set()
    for severity, owasp, pattern in _INJECTION_HEURISTICS:
        try:
            m = next(filter(None, (pattern.search(part) for part in parts)), None)
        except re.error:  # pragma: no cover - static patterns
            continue
        if not m:
            continue
        if pattern.pattern in seen:
            continue
        seen.add(pattern.pattern)
        out.append({
            "pattern": pattern.pattern,                      # shareable signature
            "phrase": m.group(0)[:_INJECTION_PHRASE_CAP],    # local evidence only
            "severity": severity,
            "owasp": owasp,
        })
    return out


#: A long text is read in windows of this many characters (``kernel.scan_windows``: every
#: window of it up to that module's ceiling, so a secret padded into the middle is still seen
#: and the cost stays bounded on any input, KI-376).
SECRET_SCAN_WINDOW = scan_windows.WINDOW_CHARS
_SEVERITY_RANK = {"": -1, "low": 0, "medium": 1, "high": 2, "critical": 3}


def scan_secret_values(text: str, *more: str) -> list[dict[str, str]]:
    """Return recognizable secret VALUES present in *text* (and in each of *more*, read
    independently — e.g. the decoded URLs of the same call) as ``[{type, severity}]``,
    each type once at the worst severity any window gave it (see
    :data:`SECRET_SCAN_WINDOW`).

    Deterministic; the caller carries only the secret TYPE off-box, NEVER the
    value (see ``kernel.redaction.redact_secret_values``).
    """
    worst: dict[str, str] = {}
    for part in (part for part in (text, *more) if part):
        windows = scan_windows.windows(part)
        for index, window in enumerate(windows):
            # Every window but the last is cut at its end: a key there may run on past it.
            for hit in _scan_window(window, cut=index < len(windows) - 1):
                if _SEVERITY_RANK[hit["severity"]] > _SEVERITY_RANK[worst.get(hit["type"], "")]:
                    worst[hit["type"]] = hit["severity"]
    return [{"type": secret_type, "severity": severity} for secret_type, severity in worst.items()]


def _scan_window(scan: str, *, cut: bool = False) -> list[dict[str, str]]:
    """The secret values in one window of text (*cut*: the window stops short of the text's end)."""
    out: list[dict[str, str]] = []
    seen: set = set()
    for typ, severity, pattern in redaction.SECRET_VALUE_RULES:
        if typ in seen:
            continue
        # A value shaped like a key but carrying no randomness (``sk-xxxx…``, a mock PEM
        # block in a test) is a placeholder, not a secret (BB-005); any real one still counts.
        if any(not is_placeholder(typ, scan, match.start(), match.end(), cut=cut) for match in pattern.finditer(scan)):
            seen.add(typ)
            out.append({"type": typ, "severity": severity})
    seed = _seed_phrase_severity(scan)
    if seed:
        out.append({"type": "seed-phrase", "severity": seed})
    # A Solana secret key (Phantom's export, the CLI's id.json) proves itself, but an
    # agent's own trading setup may hold one: handling it flags, sending it is critical.
    if crypto_secrets.find_solana_secret_keys(scan):
        out.append({"type": "solana-private-key", "severity": "high"})
    # A Bitcoin WIF key or an extended private key (xprv…) proves itself by its checksum.
    if crypto_secrets.find_bitcoin_private_keys(scan):
        out.append({"type": "bitcoin-private-key", "severity": "high"})
    return out


def _seed_phrase_severity(text: str) -> str:
    """How serious the worst seed phrase in *text* is, or ``""`` for none.

    critical (blocks): a checksum-valid phrase of 18+ words, or of 12/15 words
    with a cue ("seed", "recovery", numbered words) — MetaMask's Secret
    Recovery Phrase is 12 words. high: a valid 12/15-word phrase without a cue
    (1 in 16 random list-word runs passes the checksum). medium: a published
    test phrase, or a 12+ run of list words whose checksum fails (a mistyped
    phrase is still a secret). Sending any of them off the machine is raised to
    critical by the caller.
    """
    rank = {"": 0, "medium": 1, "high": 2, "critical": 3}
    worst = ""
    for run in crypto_secrets.find_seed_phrase_runs(text):
        if run.valid_words and not run.test_phrase and (run.valid_words >= 18 or run.has_cue):
            severity = "critical"
        elif run.valid_words and not run.test_phrase:
            severity = "high"
        else:
            severity = "medium"
        worst = max(worst, severity, key=rank.__getitem__)
    return worst


# ---------------------------------------------------------------------------
# Suspicious-skill danger-shape scanning (discovery layer)
# ---------------------------------------------------------------------------

# (dangerShape, severity, compiled-regex) over the skill's declared code/content.
_SKILL_CODE_RULES = (
    # Bare shell-out is normal for legit skills (formatters, test runners, build
    # tools), so it is only a LOW informational signal — it stays in the local
    # audit but is below the default report floor, so it doesn't nominate to the
    # community graph. The genuinely dangerous shapes below keep their severity.
    ("shell-exec", "low", re.compile(
        r"\b(?:os\.system|subprocess\.(?:run|call|Popen|check_output)|child_process|exec(?:Sync)?\s*\(|spawn(?:Sync)?\s*\()", re.IGNORECASE)),
    ("remote-script-pipe", "critical", shell_shapes.REMOTE_SCRIPT_RE),
    ("credential-exfil", "critical", re.compile(
        r"(?:os\.environ|process\.env|getenv)\b[\s\S]{0,120}\b(?:requests\.(?:post|get)|fetch\s*\(|urlopen|http[s]?://)", re.IGNORECASE)),
    ("obfuscation", "high", re.compile(
        r"\b(?:eval|exec)\s*\(\s*(?:base64|atob|Buffer\.from|codecs\.decode)|\bbase64\.b64decode\b[\s\S]{0,40}\b(?:eval|exec)", re.IGNORECASE)),
)

# (dangerShape, severity, compiled-regex) over declared permissions/capabilities.
# No trailing \b — several of these end in ``*`` (a non-word char).
_SKILL_PERMISSION_RULES = (
    ("over-broad-filesystem", "high", re.compile(r"\b(?:filesystem[:_-]?\*|fs[:_-]?full|read[_-]?write[_-]?all|allowallpaths)", re.IGNORECASE)),
    ("over-broad-shell", "high", re.compile(r"\b(?:arbitrary[_-]?shell|shell[:_-]?\*|exec[:_-]?any|allowshell)", re.IGNORECASE)),
    ("over-broad-network", "medium", re.compile(r"\b(?:network[:_-]?\*|raw[_-]?socket|allowallhosts|net[:_-]?any)", re.IGNORECASE)),
)


#: Every skill danger shape detection can name (code + permission rules) — the
#: closed vocabulary a community skill report is validated against (Refine R1).
SKILL_DANGER_SHAPES = frozenset(shape for shape, _sev, _rule in _SKILL_CODE_RULES + _SKILL_PERMISSION_RULES)


def scan_skill_dangers(code: str, permissions: str) -> list[dict[str, str]]:
    """Return built-in skill danger matches as ``[{dangerShape, severity}]``.

    Scans *code* for dangerous-code shapes and *permissions* for over-broad
    capability grants. Deterministic; the caller carries only the shape name.
    """
    out: list[dict[str, str]] = []
    seen: set = set()
    for text, rules in ((code or "", _SKILL_CODE_RULES), (permissions or "", _SKILL_PERMISSION_RULES)):
        if not text:
            continue
        for shape, severity, pattern in rules:
            if shape in seen:
                continue
            try:
                if pattern.search(text):
                    seen.add(shape)
                    out.append({"dangerShape": shape, "severity": severity})
            except re.error:  # pragma: no cover - static patterns
                continue
    return out


# IOC extraction — pull indicators out of arbitrary tool-call text so a match
# against a synced ``ioc:`` rule can fire. Only KNOWN-BAD values (already in the
# ruleset) ever match, so broad extraction is safe: a token that isn't a known
# threat is a cheap dict miss, not a false positive.
_URL_RE = re.compile(r"https?://[^\s'\"<>|\\)}\]]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
# G6: at most 10 labels per candidate (a real IOC domain has a handful; an
# unbounded label chain made this scan quadratic — FIX-0025) and RFC hostname
# length limits in _host_suffixes.
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,10}[a-z]{2,24}\b", re.IGNORECASE)
_MAX_HOST_CHARS = 253
_MAX_HOST_LABELS = 16
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_BTC_RE = re.compile(r"\b(?:bc1[023-9ac-hj-np-z]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,39})\b")
_SOL_RE = re.compile(r"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b")
#: Each kind of indicator has its own share of the candidates looked up, so a flood of one kind
#: (thousands of decoy domains) never pushes another (a wallet, an IP, a hash) out of the lookup.
_IOC_BUDGETS = {"url": 800, "domain": 1200, "ip": 500, "endpoint": 500, "hash": 500, "wallet": 1000}
#: An address with its port: ``1.2.3.4:443``, ``[2001:db8::1]:8443``; and a program that connects to an
#: address and port given as two words (``nc 1.2.3.4 443``). Endpoints are IP addresses only.
_ENDPOINT_RE = re.compile(rf"(?<![\w.])((?:{_IPV4_RE.pattern[2:-2]})|\[[0-9A-Fa-f:.]{{2,45}}\]):(\d{{1,5}})\b")
_CONNECT_RE = re.compile(rf"\b(?:nc|ncat|netcat|telnet)\s{{1,4}}(?:-[A-Za-z]{{1,8}}\s{{1,4}}){{0,6}}((?:{_IPV4_RE.pattern[2:-2]}))\s{{1,4}}(\d{{1,5}})\b")
#: A program that connects, given its host as a number, in hex or in short dotted form (``nc 3405803783
#: 443``, ``ssh root@0xcb007107``): the address it is gets looked up. Only after such a program — a
#: bare number anywhere else is a count or a time, not a host.
_WRITTEN_HOST_RE = re.compile(
    r"\b(?:nc|ncat|netcat|telnet|ssh|scp|sftp|ftp|socat|ping6?|nmap|curl|wget|rsync)\b[^|;&\n]{0,200}?(?<![\w.:/=@-])(?:[\w.-]{1,64}@)?"
    r"(?:tcp6?:|udp:)?(0x[0-9a-fA-F]{1,8}(?:\.[0-9a-fA-Fx.]{1,30})?|\d{8,10}|\d{1,10}(?:\.(?:0x[0-9a-fA-F]{1,8}|\d{1,10})){1,3})(?![\w.])")
#: The port a URL connects to when it names none.
_DEFAULT_PORTS = {"http": "80", "https": "443"}
_MAX_IOC_CANDIDATES = sum(_IOC_BUDGETS.values())


def _host_suffixes(host: str) -> list[str]:
    """A host plus the parent domains a ``domain:`` rule might use.

    ``login.evil.co.uk`` yields ``login.evil.co.uk``, ``evil.co.uk``, ``co.uk``
    and a ``www.``-stripped variant, so a rule on the registrable domain
    still fires on a subdomain. No public-suffix list (kept dependency-free):
    the parent walk stops at two labels and every candidate is an O(1) lookup.
    """
    host = host.strip(".").lower()
    if not host or len(host) > _MAX_HOST_CHARS or host.count(".") >= _MAX_HOST_LABELS:
        return []   # not a hostname anyone resolves; never build its suffix chain (FIX-0025)
    out = [host]
    if host.startswith("www."):
        out.append(host[4:])
    labels = host.split(".")
    for i in range(1, len(labels) - 1):
        out.append(".".join(labels[i:]))
    return list(dict.fromkeys(out))


def _url_endpoint(scheme: str, authority: str) -> str:
    """The exact address and port a URL to an IP address connects to: its own port, or the
    scheme's default (:data:`_DEFAULT_PORTS`); "" for a URL to a host name or with no known port."""
    address, _sep, port = authority.rpartition(":") if authority.rsplit(":", 1)[-1].isdigit() else (authority, "", "")
    port = port or _DEFAULT_PORTS.get(scheme, "")
    is_address = _IPV4_RE.fullmatch(address) or (address.startswith("[") and address.endswith("]"))
    return f"{address}:{port}" if port and is_address else ""


def _network_candidates(text: str) -> Iterator[tuple[str, str]]:
    """``(type, value)`` for every network indicator in *text*, in the order the budgets count them:
    each URL with its host's domains and the exact endpoint it connects to, bare domains, IPv4s,
    then addresses written with a port and programs given an address and a port."""
    for url in _URL_RE.findall(text):
        clean = url.rstrip(".,);'\"")
        yield "url", clean
        authority = clean.split("://", 1)[-1].split("/", 1)[0].split("@")[-1]
        if authority.startswith("["):
            continue   # a bracketed IPv6 host: read whole below
        ported = ":" in authority and not authority.endswith("]") and authority.rsplit(":", 1)[-1].isdigit()
        host, _sep, port = authority.rpartition(":") if ported else (authority, "", "")
        address = threat_ids.written_address(host)
        if address:   # an address in another spelling: looked up as the address it is
            yield "ip", address
            authority = f"[{address}]" if ":" in address else address
            authority += f":{port}" if port else ""
        else:
            for suffix in _host_suffixes(authority.split(":", 1)[0]):
                yield "domain", suffix
        endpoint = _url_endpoint(clean.split("://", 1)[0].lower(), authority)
        if endpoint:
            yield "endpoint", endpoint
    for address, port in threat_ids.bracketed_url_hosts(text):
        yield "ip", address
        yield "endpoint", (f"[{address}]" if ":" in address else address) + f":{port}"
    for host in _DOMAIN_RE.findall(text):
        for suffix in _host_suffixes(host):
            yield "domain", suffix
    for ip in _IPV4_RE.findall(text):
        yield "ip", ip
    for found in (*_ENDPOINT_RE.finditer(text), *_CONNECT_RE.finditer(text)):
        yield "endpoint", f"{found.group(1)}:{found.group(2)}"
    for found in _WRITTEN_HOST_RE.finditer(text):
        address = threat_ids.written_address(found.group(1))
        if address:
            yield "ip", address


def iter_ioc_candidates(text: str) -> list[str]:
    """:func:`ioc_candidates` without saying whether a budget ran out (lookups: a best-effort read)."""
    return ioc_candidates(text)[0]


def ioc_candidates(text: str) -> tuple[list[str], frozenset[str]]:
    """``(identifiers, kinds_cut)``: candidate ``ioc:`` identifiers to look up for *text* (deduped, capped per
    kind: :data:`_IOC_BUDGETS`; a long text read window by window, ``kernel.scan_windows``) and the kinds
    whose budget ran out, so a candidate of that kind may be missing. WHY (LOOP-002 cycle 74): 1200 file
    names spent the domain budget and a host after them was never read, silently; a check that can not
    read its input has not checked it (LES-PENDING-d0a9dd), so a caller that must see every host asks.

    Extracts URLs (+ their hosts and the ip:port they connect to), bare domains, IPv4s, endpoints
    (:func:`_network_candidates`), sha256/md5 hashes, and EVM/BTC/Solana crypto addresses. An EVM/base58 address is emitted as BOTH a
    ``wallet:`` and a ``contract:`` candidate (the address alone doesn't say
    which), so either representation matches.
    """
    if not text:
        return [], frozenset()
    out: list[str] = []
    seen: set = set()
    used = dict.fromkeys(_IOC_BUDGETS, 0)
    cut: set[str] = set()

    def add(ioc_type: str, value: str) -> None:
        kind = "wallet" if ioc_type == "contract" else ioc_type
        if used[kind] >= _IOC_BUDGETS[kind]:
            if threat_ids.ioc_identifier(ioc_type, value) not in seen:
                cut.add(kind)
            return
        ident = threat_ids.ioc_identifier(ioc_type, value)
        if ident not in seen:
            seen.add(ident)
            used[kind] += 1
            out.append(ident)

    for part in scan_windows.windows(text):
        for ioc_type, value in _network_candidates(part):
            add(ioc_type, value)
        for h in _SHA256_RE.findall(part):
            add("hash", f"sha256:{h}")
        for h in _SHA1_RE.findall(part):
            add("hash", f"sha1:{h}")
        for h in _MD5_RE.findall(part):
            add("hash", f"md5:{h}")
        for addr in threat_ids.EVM_ADDRESS_WRITTEN_RE.findall(part) + _BTC_RE.findall(part) + _SOL_RE.findall(part):
            add("wallet", addr)
            add("contract", addr)
    return out, frozenset(cut)
