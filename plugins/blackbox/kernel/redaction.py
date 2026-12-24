"""Redaction — THE one implementation that scrubs secret values out of text.

Every place that writes or sends text that might hold a secret (the local
audit logs, the private audit record, the opt-in LLM reviewer) goes through
this module, so a secret shape learned once is scrubbed everywhere (quality
item G1). The same rule table is detection's source for "the agent is
handling a real secret" findings.

Usage::

    from ..kernel import redaction
    safe = redaction.redact_secret_values(text)
    for secret_type, severity, pattern in redaction.SECRET_VALUE_RULES: ...
"""

from __future__ import annotations

import base64
import binascii
import re

from .crypto_secrets import redact_bitcoin_keys, redact_own_keys, redact_seed_phrases, redact_solana_keys, text_view
from .linear_search.runs import FirstInRun

# ---------------------------------------------------------------------------
# Secret VALUE detection — an actual key/token/private-key present in tool args.
# This is the "the agent is handling/leaking a real secret" signal, distinct
# from touching a secret FILE. Format-anchored so only unambiguous secret shapes
# match (a legit `Authorization: Bearer <opaque>` API call is NOT flagged, but a
# recognizable provider key or a private-key block is).
# ---------------------------------------------------------------------------

#: What follows the first part of a signed web token: its claims and its signature.
_JWT_REST = r"\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
SECRET_VALUE_RULES = (
    # The WHOLE block — through its END line, or to the end of the text when the
    # block was cut off — so redaction removes the key material, not just the
    # header line (KI-178). Any armour label counts: ``ENCRYPTED PRIVATE KEY`` and PGP's
    # ``PGP PRIVATE KEY BLOCK`` are key material too (at most three label words, so the
    # rule stays linear).
    ("private-key", "critical", re.compile(
        r"-----BEGIN (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?-----"
        r"[\s\S]*?(?:-----END [A-Z0-9 ]{0,64}PRIVATE KEY(?: BLOCK)?-----|\Z)")),
    # AKIA is a long-lived key, ASIA a temporary (STS) one: both open the account.
    ("aws-access-key", "high", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("anthropic-api-key", "high", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai-api-key", "high", re.compile(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("github-token", "high", re.compile(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,}")),
    ("gitlab-token", "high", re.compile(r"\bgl(?:pat|dt|rt|ptt)-[A-Za-z0-9_-]{20,}")),
    ("huggingface-token", "high", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("slack-token", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", "high", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-key", "high", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}")),
    ("gcp-service-account-key", "high", re.compile(r'"type"\s*:\s*"service_account"')),
    ("jwt", "medium", FirstInRun(r"\beyJ[A-Za-z0-9_-]{8,}" + _JWT_REST, run="[A-Za-z0-9_-]", rest=_JWT_REST)),
    # A raw wallet key (MetaMask "Export private key": 64 hex) is shaped exactly
    # like a transaction hash, so it counts only right after a key LABEL —
    # PRIVATE_KEY=, "privateKey": "…", private key: …, PK= (Polymarket's env
    # name), wallet_key / eth_key / key= — or inside a key-taking call
    # (eth_account's Account.from_key(…), viem's privateKeyToAccount(…), ethers'
    # new Wallet(…)). "public key" is never a label. The value is 64+ hex (0x / 0X,
    # anything after it — a key followed by a letter or more hex is still a key).
    # The label goes with the value when redacted.
    # Handling one flags (an agent's own trading config holds one); sending it out
    # is critical (KI-380).
    # Linear time: the name around the keyword is at most 64 characters each side;
    # the unbounded `[A-Za-z0-9_]*` before it backtracked quadratically ("privatekey"
    # x 1000 took 0.2 s on every redaction, KI-382).
    ("wallet-private-key", "high", re.compile(
        r"(?:\b(?:[A-Za-z0-9_]{0,64}?(?:private[ _-]?key|priv[_-]?key|secret[ _-]?key|signer[ _-]?key|signing[ _-]?key"
        r"|wallet[ _-]?key|eth[_-]?key|evm[_-]?key|account[_-]?key)[A-Za-z0-9_]{0,64}|pk|(?<!public )(?<!public_)(?<!public-)key)"
        r"(?:\\?[\"'])?[ \t]*(?:[:=]|\bis\b)[ \t]*(?:\\?[\"'])?"
        r"|\b(?:from_key|from_private_key|fromPrivateKey|privateKeyToAccount|Wallet|Account)[ \t]*\([ \t]*[\"'`]?)"
        r"(?:0x)?[0-9a-f]{64}[0-9a-f]*",
        re.IGNORECASE)),
    # A Solana seed half (32 bytes, 43-44 base58 characters) has no self-check and reads
    # like an address, so it counts only after a Solana key label (SOLANA_PRIVATE_KEY=,
    # solanaSecretKey: …). A bare one stays a gap (KI-380).
    ("wallet-private-key", "high", re.compile(
        r"\b[A-Za-z0-9_]{0,32}?(?:sol(?:ana)?|phantom|keypair)[_ -]?(?:private|secret)?[_ -]?(?:key|seed)[A-Za-z0-9_]{0,32}"
        r"[\"']?[ \t]*[:=][ \t]*[\"']?[1-9A-HJ-NP-Za-km-z]{43,44}(?![1-9A-HJ-NP-Za-km-z])",
        re.IGNORECASE)),
)


# Redaction-only shapes: scrubbed from anything written or sent, but too broad
# to be detection signals (they would raise findings on ordinary text).
_REDACTION_ONLY_RULES = (
    # Shorter/older provider keys than the detection rules above require.
    ("api-key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")),
    ("github-token", re.compile(r"\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{16,}")),
    # WHY: the shapes above begin with a word boundary, so a token written right after a letter ("x" or "é" before a
    # GitHub token, a name run together with its key) matched nothing and was kept whole (security finding
    # 2026-12-23). These match each provider's own exact form — its distinctive prefix and its length — with no
    # boundary before it: a word merely ending in a prefix's letters ("task-…", "laughs_counter_…") is kept.
    # Redaction only: a glued shape is never a detection finding by itself. Each starts at a literal prefix, so the
    # pass stays linear on a long command (LES-271).
    ("github-token", re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{82,})")),
    ("anthropic-api-key", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai-api-key", re.compile(r"sk-proj-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{48,}")),
    ("aws-access-key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])")),
    ("gitlab-token", re.compile(r"gl(?:pat|dt|rt|ptt)-[A-Za-z0-9_-]{20,}")),
    ("slack-token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("stripe-key", re.compile(r"(?:sk|rk)_live_[0-9a-zA-Z]{20,}")),
    ("huggingface-token", re.compile(r"hf_[A-Za-z0-9]{34,}")),
    # Shapes with no detection rule of their own (security review AM1, AM2, and the providers that had none): a signed
    # web token with no boundary before it (a query's ``token%3DeyJ…`` once decoded, a name run into it), OpenAI's
    # service-account and admin keys, npm, PyPI, Slack's app and refresh tokens, Stripe's webhook secrets, DigitalOcean.
    ("openai-api-key", re.compile(r"sk-(?:svcacct|admin)-[A-Za-z0-9_-]{20,}")),
    ("npm-token", re.compile(r"npm_[A-Za-z0-9]{36,}")),
    ("pypi-token", re.compile(r"pypi-[A-Za-z0-9_-]{50,}")),
    ("slack-token", re.compile(r"xapp-[0-9]+-[A-Za-z0-9-]{10,}|xoxe(?:\.xox[bp])?-[0-9]+-[A-Za-z0-9-]{10,}")),
    ("stripe-key", re.compile(r"whsec_[A-Za-z0-9]{32,}")),
    ("digitalocean-token", re.compile(r"do[opr]_v1_[a-f0-9]{64}")),
    # Last, as the bridge runs it: with no boundary a token could start at every "eyJ" of a long run, so it is searched
    # from the run's first start only (FirstInRun: what must follow the run first), in time that follows the text.
    ("jwt", FirstInRun(r"eyJ[A-Za-z0-9_-]{8,}" + _JWT_REST, run="[A-Za-z0-9_-]", rest=_JWT_REST)),
)
_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
#: THE words that mark a name as holding a secret, as regex fragments matched without regard
#: to case anywhere inside a longer name (``AWS_SECRET_ACCESS_KEY``, ``refresh_token``,
#: ``clientSecret``). One list for both places a name is judged: a ``name=value`` in text
#: (below) and a key of a structure being logged (:data:`SECRET_NAME_RE`, used by
#: ``audit.redaction``). They were two lists and had drifted: one lacked ``access_key``,
#: the other ``authorization``.
SECRET_NAME_WORDS = ("api[_-]?key", "token", "secret", "password", "passwd", "credential",
                     "authorization", "private[_-]?key", "access[_-]?key")
_SECRET_NAME_PATTERN = "|".join(SECRET_NAME_WORDS)
#: Matches a name that holds a secret (search it in the name).
SECRET_NAME_RE = re.compile(_SECRET_NAME_PATTERN, re.IGNORECASE)

# A secret-named key followed by `:` or `=` and a value: `DB_PASSWORD=...`,
# `"api_key": "..."`. The key name stays (it explains the log line); the value
# goes. A value already replaced by a typed marker (`[REDACTED_...]`) is kept.
# Linear time on hostile text: a bounded look-ahead finds the keyword inside the
# name, then at most 64 name characters are taken possessively (`{1,64}+`, no
# backtracking); a longer run cannot be one name, so it is not rescanned per position.
# A quote may be backslash-escaped (a JSON document carried inside a JSON string:
# ``\\"api_key\\": \\"...\\"``); the value never starts at that escaped quote.
# The earlier `\b[...]*(?:keyword)[...]*` re-split every long word run and took
# seconds per KB on text like "tokens-tokens-..." — on every tool call (KI-373).
_SECRET_ASSIGNMENT_RE = re.compile(
    r"(?P<key>\b(?=[A-Za-z0-9_-]{0,64}?(?:" + _SECRET_NAME_PATTERN + r"))[A-Za-z0-9_-]{1,64}+(?:\\?[\"'])?)"
    r"(?P<sep>\s*[:=]\s*(?:\\?[\"'])?)"
    r"(?P<value>(?!\\[\"'])[^\s\"'\[\],;]{8,})",
    re.IGNORECASE,
)

# The credential forms the assignment rule above can not see (external review, 2026-11-28).
# Each keeps what explains the line (the header name, the scheme, the user name) and drops the
# secret; each is idempotent (a value already ``[REDACTED…]`` is left as it is).
#
#: The names whose value is a secret however short (``password=abc``): the token- and key-named
#: ones keep the 8-character floor above, so ``max_tokens=4096`` stays readable.
STRONG_SECRET_WORDS = ("password", "passwd", "passphrase", "secret", "credential")
_STRONG_NAME_PATTERN = "|".join(STRONG_SECRET_WORDS)
_SHORT_SECRET_RE = re.compile(
    r"(?P<key>\b(?=[A-Za-z0-9_-]{0,64}?(?:" + _STRONG_NAME_PATTERN + r"))[A-Za-z0-9_-]{1,64}+(?:\\?[\"'])?)"
    r"(?P<sep>\s*[:=]\s*(?:\\?[\"'])?)"
    r"(?P<value>(?!\\[\"'])[^\s\"'\[\],;]{1,7})(?![^\s\"'\[\],;])",
    re.IGNORECASE,
)
#: A secret-named name with a QUOTED value, spaces and all (``password="my long pass"``).
_QUOTED_SECRET_RE = re.compile(
    r"(?P<key>\b(?=[A-Za-z0-9_-]{0,64}?(?:" + _SECRET_NAME_PATTERN + r"))[A-Za-z0-9_-]{1,64}+(?:\\?[\"'])?)"
    r"(?P<sep>[ \t]*[:=][ \t]*)(?P<quote>\\?[\"'])(?P<value>[^\"'\r\n]{1,512})(?P=quote)",
    re.IGNORECASE,
)
#: An ``Authorization:`` / ``Proxy-Authorization:`` header: the rest of its line is read by
#: :func:`_header_value` (scheme kept, credential dropped).
_AUTH_HEADER_RE = re.compile(
    r"(?P<head>\b(?:proxy-)?authorization(?:\\?[\"'])?[ \t]*[:=][ \t]*(?:\\?[\"'])?)(?P<rest>[^\r\n\"',;]{1,1024})",
    re.IGNORECASE,
)
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")
#: ``Basic <base64>`` anywhere: redacted when the base64 decodes to ``user:password``.
_BASIC_RE = re.compile(r"\bBasic[ \t]+(?P<value>[A-Za-z0-9+/]{4,}={0,2})(?![A-Za-z0-9+/=])", re.IGNORECASE)
#: curl's ``-u`` / ``--user`` / ``--proxy-user`` / ``-U`` value, a user and a password (``=`` or a space).
_USER_OPTION_RE = re.compile(
    r"(?P<opt>(?<![^\s\"'])(?:-u|-U|--user|--proxy-user)(?:[ \t]+|=)[\"']?)(?P<user>[^\s\"':]{1,128}):(?P<pw>[^\s\"']{1,256})")
#: A URL's user information (``scheme://`` user ``:`` password ``@`` host): its password part.
_URL_PASSWORD_RE = re.compile(r"(?P<pre>\b[a-z][a-z0-9+.-]{0,30}://[^\s/?#@:'\"<>]{1,128}):(?P<pw>[^\s/?#@'\"<>]{1,256})@",
                              re.IGNORECASE)
#: A ``Cookie:`` / ``Set-Cookie:`` header (or the same pair in a JSON object): the whole value is
#: session material. Only the colon form, so code like ``cookie = jar.get()`` stays readable.
_COOKIE_HEADER_RE = re.compile(
    r"(?P<head>\b(?:set-)?cookie(?:\\?[\"'])?[ \t]*:[ \t]*(?:\\?[\"'])?)(?!\[REDACTED)(?P<rest>[^\s\"'\\][^\r\n\"']{0,4095})",
    re.IGNORECASE)
#: A long option that takes a secret as its NEXT word (``--password hunter2``, ``--token x``,
#: ``--cookie a=b``); the ``=`` form is the assignment rule's. ``--password-stdin`` and
#: ``--token-file`` name no secret and are not matched (the name must end at the keyword).
_SECRET_OPTION_RE = re.compile(
    r"(?P<opt>(?<![^\s\"'])--(?:[a-z0-9]{1,24}-){0,4}(?:password|passwd|passphrase|secret|token|api-?key|cookie)"
    r"[ \t]+[\"']?)(?!\[REDACTED)(?P<pw>[^\s\"'<-][^\s\"']{0,255})", re.IGNORECASE)   # never a redirect (<<< T, <file)
#: The password glued to ``-p`` in the MySQL family's clients, and ``sshpass -p`` (glued or
#: spaced). ``-p`` means something else to most other tools (``mkdir -p``, ``ssh -p 22``), so
#: the command is named.
_DB_PASSWORD_RE = re.compile(
    r"(?P<pre>\b(?:mysql|mysqldump|mysqladmin|mysqlsh|mariadb|mariadb-dump|mariadb-admin)\b[^\r\n|;&]{0,200}?"
    r"(?<=[ \t])-p)(?!\[REDACTED)(?P<pw>[^\s\"'|;&]{1,256})")
_SSHPASS_RE = re.compile(r"(?P<pre>\bsshpass[ \t]+-p[ \t]*[\"']?)(?!\[REDACTED)(?P<pw>[^\s\"']{1,256})")
#: Secrets given as a SEPARATE argument (security finding, LOOP-002 cycle 56; CWE-532): a per-program
#: table, because a short flag or a bare word is a secret only to the program that reads it so
#: (``docker run -p`` is a port, ``docker login -p`` a password). Each pattern's first group is kept;
#: :data:`_FLAG_SECRET` closes that group, so a pattern ending in a flag leaves it open.
_FLAG_SECRET = r"[ \t]*[\"']?)(?!\[REDACTED)(?P<pw>[^\s\"'|;&][^\s\"'|;&]{0,255})"
_PROGRAM_SECRET_RES = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    # docker / podman / nerdctl login -p PASSWORD
    r"(?P<pre>\b(?:docker|podman|nerdctl)[ \t]+(?:[^\r\n|;&]{0,80}?[ \t])?login\b[^\r\n|;&]{0,200}?(?<=[ \t])-p" + _FLAG_SECRET,
    # macOS security add-/find-/set-(generic|internet)-password … -w PASSWORD (a bare -w prompts instead)
    r"(?P<pre>\bsecurity[ \t]+(?:add|set)-(?:generic|internet)-password\b[^\r\n|;&]{0,300}?(?<=[ \t])-w(?=[ \t]+[\"']?[^\s\"'-])" + _FLAG_SECRET,
    # openssl -pass/-passin/-passout pass:SECRET, and openssl enc -k SECRET
    r"(?P<pre>(?<![^\s\"'])-pass(?:in|out)?[ \t]+[\"']?pass:)(?!\[REDACTED)(?P<pw>[^\s\"']{1,256})",
    r"(?P<pre>\bopenssl\b[^\r\n|;&]{0,200}?(?<=[ \t])-k" + _FLAG_SECRET,
    # a config setter given a secret-named key, then its value: aws configure set aws_secret_access_key V
    r"(?P<pre>\b(?:aws[ \t]+configure[ \t]+set|(?:npm|yarn|pnpm)[ \t]+config[ \t]+set|git[ \t]+config(?:[ \t]+--(?:global|local|system))?)"
    r"[ \t]+[\w.:/@-]*(?:secret|password|passwd|passphrase|token|auth|access_key|api_?key)[\w.:/@-]*[ \t]+[\"']?)(?!\[REDACTED)(?P<pw>[^\s\"'|;&]{1,256})",
    # what is echoed into a program that reads its secret from its input: echo T | gh auth login --with-token
    r"(?P<pre>\b(?:echo|printf)(?:[ \t]+-[neE]+)*(?:[ \t]+'%s(?:\\n)?')?[ \t]+[\"']?)(?!\[REDACTED)(?P<pw>[^\s\"'|;&]{1,256})"
    r"(?=[\"']?[ \t]*\|[^\r\n;&]{0,200}?--(?:with-token|password-stdin|token-stdin)\b)",
    r"(?P<pre>--(?:with-token|password-stdin|token-stdin)\b[^\r\n|;&]{0,100}?<<<[ \t]*[\"']?)(?!\[REDACTED)(?P<pw>[^\s\"'|;&]{1,256})",
    # a heredoc on the line of such a program (`cat <<EOF | docker login --password-stdin`): its body
    # (only from a line's start: a lookahead tried at every position of a long line is quadratic)
    r"(?P<pre>(?<![^\r\n])(?=[^\r\n]*--(?:with-token|password-stdin|token-stdin)\b)[^\r\n]*?<<-?[ \t]*[\"']?(?P<tag>[A-Za-z_]\w{0,31})[\"']?"
    r"[^\r\n]*\r?\n)(?!\[REDACTED)(?P<pw>[^\r\n]{1,256}(?:\r?\n(?!(?P=tag)\b)[^\r\n]{0,256}){0,8})",
))
_REDACTED = "[REDACTED]"
_DIGITS = re.compile(r"[0-9]+")


def _header_value(found: re.Match) -> str:
    """An authorization header's line with its credential dropped: ``Basic x`` -> ``Basic [REDACTED]``,
    a bare credential -> ``[REDACTED]``; whatever follows the credential is kept."""
    rest = found.group("rest")
    words = rest.split(" ")
    at = 1 if len(words) > 1 and _SCHEME.match(words[0]) else 0
    if words[at].startswith("[REDACTED"):
        return found.group(0)
    words[at] = _REDACTED
    return found.group("head") + " ".join(words)


def _basic_value(found: re.Match) -> str:
    value = found.group("value")
    if len(value) % 4:
        return found.group(0)
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return found.group(0)
    return "Basic " + _REDACTED if b":" in decoded else found.group(0)


def _user_option(found: re.Match) -> str:
    user, password = found.group("user"), found.group("pw")
    if _DIGITS.fullmatch(user) and _DIGITS.fullmatch(password):   # ``docker run -u 1000:1000``: a user and group id
        return found.group(0)
    return f"{found.group('opt')}{user}:{_REDACTED}"


def redact_credentials(text: str) -> str:
    """*text* with the credential forms of :data:`_AUTH_HEADER_RE` .. :data:`_SHORT_SECRET_RE` dropped
    (a step of :func:`redact_secret_values`): authorization and cookie headers, ``Basic``,
    ``-u user:pw``, a URL's password, a secret given as an option's next word, a database
    client's ``-pVALUE``, ``sshpass -p``, the per-program secret arguments of
    :data:`_PROGRAM_SECRET_RES` (``docker login -p``, ``security … -w``, openssl's ``pass:``, a
    config setter's secret-named key, a token echoed into ``--with-token``), and quoted or short
    secret-named values."""
    out = _AUTH_HEADER_RE.sub(_header_value, text)
    out = _BASIC_RE.sub(_basic_value, out)
    out = _USER_OPTION_RE.sub(_user_option, out)
    out = _URL_PASSWORD_RE.sub(lambda found: f"{found.group('pre')}:{_REDACTED}@", out)
    out = _COOKIE_HEADER_RE.sub(lambda found: found.group("head") + _REDACTED, out)
    for option in (*_PROGRAM_SECRET_RES, _SECRET_OPTION_RE, _DB_PASSWORD_RE, _SSHPASS_RE):
        out = option.sub(lambda found: found.group(1) + _REDACTED, out)
    out = _QUOTED_SECRET_RE.sub(lambda found: f"{found.group('key')}{found.group('sep')}{found.group('quote')}{_REDACTED}{found.group('quote')}", out)
    return _SHORT_SECRET_RE.sub(lambda found: f"{found.group('key')}{found.group('sep')}{_REDACTED}", out)


def redact_secret_values(text: str) -> str:
    """Replace every recognizable secret value in *text* with a marker.

    Percent escapes are decoded first (a URL is read as its receiver reads it). Wallet
    seed phrases become ``[REDACTED_SEED_PHRASE]`` and verified Solana
    secret keys ``[REDACTED_SOLANA_KEY]``; Bitcoin WIF and extended keys
    ``[REDACTED_BITCOIN_PRIVATE_KEY]`` / ``[REDACTED_EXTENDED_PRIVATE_KEY]``; a raw
    64-hex key that opens one of the operator's listed addresses (Trader Shield settings)
    ``[REDACTED_WALLET_PRIVATE_KEY]``; known secret
    shapes become typed markers (``[REDACTED_PRIVATE_KEY]``);
    bearer tokens become ``Bearer [REDACTED]``; secret-named assignments keep
    their key and lose their value (``DB_PASSWORD=[REDACTED]``), a quoted or a short
    password's too; an authorization header, ``Basic`` credentials, curl's ``-u`` value
    and a URL's ``user:password@`` lose the secret part (:func:`redact_credentials`). Truncate
    AFTER calling this, never before — a secret cut in half no longer matches.
    """
    # A URL is read the way its receiver reads it: %2C, %3D, %20 and double-encoded escapes
    # decoded first, so no rule is dodged by encoding (KI-377).
    out = text_view.percent_decoded(str(text))
    out = redact_seed_phrases(out)          # wallet seed phrases first: words no shape rule recognises
    out = redact_solana_keys(out)           # then Solana keys: proven by their own Ed25519 self-check
    out = redact_bitcoin_keys(out)          # then Bitcoin WIF / xprv keys: proven by their Base58Check checksum
    for typ, _severity, pattern in SECRET_VALUE_RULES:
        out = pattern.sub(f"[REDACTED_{typ.upper().replace('-', '_')}]", out)
    out = redact_own_keys(out)              # then UNLABELLED raw keys of the operator's listed addresses (KI-377)
    for typ, pattern in _REDACTION_ONLY_RULES:
        out = pattern.sub(f"[REDACTED_{typ.upper().replace('-', '_')}]", out)
    out = redact_credentials(out)           # headers, Basic, -u user:pw, URL passwords, quoted and short secrets
    out = _BEARER_RE.sub("Bearer [REDACTED]", out)
    return _SECRET_ASSIGNMENT_RE.sub(lambda m: f"{m.group('key')}{m.group('sep')}[REDACTED]", out)
