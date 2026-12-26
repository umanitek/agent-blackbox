"""Redaction for anything written to the local audit logs.

:func:`sanitize_text` caps and scrubs one string (secret-shaped values, bearer
tokens); :func:`redact` walks nested values. Secret VALUE patterns come from
``kernel.redaction`` — the one implementation (G1).

A secret can also be ASSEMBLED from pieces that are each harmless — a seed phrase
passed as a list of words (``{"words": ["abandon", …]}``), one word per dict value, the
words as dict KEYS, or a Solana key as a list of 64 numbers. :func:`redact` reads the
pieces of a structure together first and blanks every piece that belongs to such a
secret (KI-377), then scrubs each string as before. :func:`redact_detail` is the same for an
audit row's detail, whose own words (the decision, the tool's name) are no piece of the agent's text.

:func:`outcome_of` is all a row keeps of what a tool answered (BB-318).
"""

from __future__ import annotations

import json
from typing import Any, Callable, Optional

from ..kernel.redaction import SECRET_NAME_RE, redact_secret_values
from ..kernel import crypto_secrets, display_safety

# ---------------------------------------------------------------------------
# Redaction (ported verbatim from the original plugin/node-ui regexes)
# ---------------------------------------------------------------------------

_MAX_TEXT = 2000
#: Text past ``max_len`` is cut BEFORE redaction once it is longer than this margin
#: allows (a 4096-bit PEM key is ~3.3 KB, a 24-word phrase ~200 characters), so a
#: megabyte argument costs no more than a few kilobytes of redaction (KI-382)…
_REDACTION_MARGIN = 8192
#: …and the last characters of such a pre-cut are dropped after redaction: a secret
#: split by the cut sits there, and must never reach the log half-redacted.
_CUT_GUARD = 1024
#: What :func:`sanitize_text` puts at the end of a text it cut to its length (a reader can tell it was cut).
TRUNCATED = "...[truncated]"
#: Structure walks mirror :func:`redact`'s own bounds.
_MAX_DEPTH = 5
_MAX_ITEMS = 50
_SOLANA_KEY_BYTES = 64

#: The fields of an audit row's detail that hold Blackbox's own words. WHY they are read apart (BB-243): "flag", "ask",
#: "allow", "write", "edit" and "error" are seed-list words, so a phrase in the call's arguments ran on into them.
_OWN_FIELDS = ("decision", "tool_name", "result_status")

#: A key whose NAME says it holds a secret: the kernel's one list of such names.
_SECRET_KEY_RE = SECRET_NAME_RE


def sanitize_text(value: str, max_len: int = _MAX_TEXT) -> str:
    """Redact common secret shapes from *value*, fold CR/LF and strip control
    characters (R8: a value can never forge a log line or drive a terminal
    that tails the log), then truncate to *max_len*.

    Redacts with ``kernel.redaction`` (the one implementation) BEFORE
    truncating, so a secret never lands raw — or half-cut — in the audit log.
    """
    text = str(value)
    precut = len(text) > max_len + _REDACTION_MARGIN
    if precut:
        text = text[:max_len + _REDACTION_MARGIN]
    redacted = redact_secret_values(text)
    if precut:
        redacted = redacted[:max(0, len(redacted) - _CUT_GUARD)]
    text = display_safety.log_safe(redacted, limit=max_len + 32)
    if precut or len(text) > max_len:
        return text[:max_len] + TRUNCATED
    return text


# A visitor sees each piece a walk reaches: ("value" | "key", text) or ("bytes", list of
# ints); it returns the piece's replacement, or None to keep it.
_Visitor = Callable[[str, Any], Optional[Any]]


def _walk(value: Any, depth: int, visit: _Visitor) -> Any:
    """*value* rebuilt with each piece the visitor replaces (same bounds as :func:`redact`)."""
    if depth > _MAX_DEPTH:
        return value
    if isinstance(value, str):
        replaced = visit("value", value)
        return value if replaced is None else replaced
    if isinstance(value, (list, tuple)):
        items = list(value)
        if len(items) == _SOLANA_KEY_BYTES and all(type(item) is int and 0 <= item < 256 for item in items):
            replaced = visit("bytes", items)
            return items if replaced is None else replaced
        return [_walk(item, depth + 1, visit) for item in items[:_MAX_ITEMS]]
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, child in value.items():
            new_key = visit("key", key) if isinstance(key, str) else None
            out[key if new_key is None else new_key] = _walk(child, depth + 1, visit)
        return out
    return value


def _hit_pieces(pieces: list[str]) -> set[int]:
    """Indexes of the *pieces* that belong to a seed phrase read across them, joined in order."""
    starts, text = [], ""
    for piece in pieces:
        starts.append(len(text))
        text += piece + " "
    hits: set[int] = set()
    for start, end in crypto_secrets.seed_phrase_spans(text):
        hits.update(index for index, piece_start in enumerate(starts)
                    if piece_start < end and piece_start + len(pieces[index]) > start)
    return hits


def _blank_assembled_secrets(value: Any) -> Any:
    """*value* with every piece of a secret assembled across pieces replaced by its marker:
    a seed phrase across the string values (or across the dict keys), a Solana key as a
    list of 64 numbers. Values and keys are read apart — a key between two words would
    otherwise break the phrase."""
    pieces: dict[str, list[Any]] = {"value": [], "key": [], "bytes": []}
    _walk(value, 0, lambda kind, piece: pieces[kind].append(piece))
    hits = {kind: _hit_pieces(pieces[kind]) for kind in ("value", "key")}
    if not hits["value"] and not hits["key"] and not pieces["bytes"]:
        return value
    seen = {"value": 0, "key": 0}

    def blank(kind: str, piece: Any) -> Optional[Any]:
        if kind == "bytes":
            return crypto_secrets.SOLANA_KEY_MARKER if crypto_secrets.is_solana_secret_key(bytes(piece)) else None
        index = seen[kind]
        seen[kind] += 1
        if index not in hits[kind]:
            return None
        return crypto_secrets.SEED_PHRASE_MARKER if kind == "value" else f"{crypto_secrets.SEED_PHRASE_MARKER}#{index}"

    return _walk(value, 0, blank)


def redact(value: Any, depth: int = 0) -> Any:
    """Recursively redact secrets from an arbitrary JSON-ish structure: secrets assembled
    across its pieces first (see module doc), then each string and each key on its own."""
    if depth == 0 and isinstance(value, (list, tuple, dict)):
        value = _blank_assembled_secrets(value)
    if depth > _MAX_DEPTH:
        return "[truncated-depth]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return sanitize_text(value)
    if isinstance(value, (list, tuple)):
        return [redact(item, depth + 1) for item in list(value)[:_MAX_ITEMS]]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, child in value.items():
            key_str = sanitize_text(str(key), 200)   # a key is text an agent chose: scrubbed too (KI-377)
            if _SECRET_KEY_RE.search(key_str):
                out[key_str] = "[REDACTED]"
            elif key_str.lower() in {"content", "body", "input", "prompt"} and isinstance(child, str):
                out[key_str] = sanitize_text(child, 1200)
            else:
                out[key_str] = redact(child, depth + 1)
        return out
    return sanitize_text(str(value))


def redact_detail(detail: dict[str, Any], event: str = "") -> dict[str, Any]:
    """An audit row's *detail*, redacted. The :data:`_OWN_FIELDS` at its top are scrubbed each on its
    own, never read together with the agent's text; a field of that name inside the arguments is the agent's.
    Of a tool call that ended (*event* ``post_tool_call``) its outcome is kept in place of its result and error (BB-318)."""
    if event == "post_tool_call" and ("result" in detail or "error" in detail):
        detail = {**{key: value for key, value in detail.items() if key not in ("result", "error")},
                  **outcome_of(detail.get("result"), detail.get("error"))}
    own = {key: redact(value) for key, value in detail.items() if key in _OWN_FIELDS}
    return {**own, **redact({key: value for key, value in detail.items() if key not in _OWN_FIELDS})}


#: A longer answer is not parsed for its exit code (cost on the agent's path): only its length and first words tell.
_MAX_PARSED = 1024 * 1024
_ERROR_STARTS = ("error", "traceback (most recent call last)")
_BLOCKED_STARTS = ("blocked", "blackbox blocked")


def outcome_of(result: Any, error: Any = None) -> dict[str, Any]:
    """What a row keeps of a tool's answer, never its text (a file it read, what a command printed): ``result_status``
    (``ok`` | ``error`` | ``blocked``, "" when the tool answered nothing), ``result_chars`` (how long its texts were)
    and ``exit_code`` when it gave one. *error*: the host's own word that the call failed. OpenClaw's writer has the
    same rule (``integrations/openclaw/src/audit.ts``); one test runs both on the same answers.

    ``outcome_of('{"output": "a b", "exit_code": 1}')`` → ``{"result_status": "error", "result_chars": 33, "exit_code": 1}``"""
    answer = result
    if isinstance(result, str) and result.lstrip()[:1] == "{" and len(result) <= _MAX_PARSED:
        try:
            answer = json.loads(result)
        except (ValueError, RecursionError):   # not JSON after all: judged as plain text
            answer = result
    parts = [answer, answer.get("details")] if isinstance(answer, dict) else []
    parts = [part for part in parts if isinstance(part, dict)]
    codes = [part[key] for part in parts for key in ("exit_code", "exitCode") if type(part.get(key)) is int]
    failure = error or next((part["error"] for part in parts if part.get("error")), None)
    words = (failure if isinstance(failure, str) else result if isinstance(answer, str) else "").lstrip()[:64].lower()
    if words.startswith(_BLOCKED_STARTS):
        status = "blocked"
    elif failure or any(codes[:1]) or words.startswith(_ERROR_STARTS) or any(
            part.get("isError") is True or part.get("success") is False or part.get("status") in ("error", "failed") for part in parts):
        status = "error"
    else:
        status = "" if result is None else "ok"
    return {"result_status": status, "result_chars": _text_chars(result), **({"exit_code": codes[0]} if codes else {})}


def _text_chars(value: Any, depth: int = 0) -> int:
    """How many characters of text *value* holds, at any depth a row is read to."""
    if isinstance(value, str):
        return len(value)
    if depth > _MAX_DEPTH or not isinstance(value, (dict, list, tuple)):
        return 0
    return sum(_text_chars(item, depth + 1) for item in (value.values() if isinstance(value, dict) else value))
