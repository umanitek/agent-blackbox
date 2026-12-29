"""The engine's side of the error contract: the stable codes, and the envelope every failed v1 answer carries.

Usage (the v1 handlers, P4)::

    body = error_body("agent_cannot_change", "an agent can not change settings", request_id=rid,
                      base_url="http://127.0.0.1:9700")
    return JSONResponse({"error": dataclasses.asdict(body)}, status_code=403)

``doc_url`` is never empty: it is the engine's own help page for the code (``/docs/errors/<code>``, served
offline by the dashboard's docs pages). The clients map each of :data:`CODES` to one error class; a test keeps
the engine's list and both clients' tables equal.
"""

from __future__ import annotations

from typing import Mapping, Optional

from .models import ERROR_CODES, ErrorBody

DOC_PATH = "/docs/errors/"
#: Every code a v1 answer may carry (design §5.3): one definition, the records' (``ErrorBody.code``'s known values).
CODES = ERROR_CODES
#: The codes a CLIENT raises itself, never in an engine's answer (no engine answered, or the client refused the call on
#: the engine's verdict). They are no answer's code, but every client error links a help page, so these have pages too.
CLIENT_CODES = ("engine_not_running", "engine_timeout", "engine_connection_lost", "blocked")
#: Every code with a help page (``/docs/errors/<code>``).
HELP_CODES = CODES + CLIENT_CODES
#: One line per code: what it means and what to do. The fallback help page when no written page exists.
DESCRIPTIONS = {
    "engine_unavailable": "The engine could not do this right now (it is broken, or busy). Try again shortly.",
    "engine_starting": ("The engine is starting: it has not read its saved settings, or taken its port, yet. Try again "
                        "after the wait its Retry-After names."),
    "engine_identity_unproven": "The program on the engine's port could not prove it is Blackbox; nothing secret was sent.",
    "engine_too_old": "The engine is older than this client needs. Update Blackbox.",
    "not_authorized": "This request needs a credential this caller does not hold.",
    "scope_refused": "This caller's scope (owner, agent or unidentified) may not use this operation.",
    "agent_cannot_change": "An agent may ask and read about itself, never change Blackbox's settings or permissions.",
    "read_only_view": ("This is the dashboard's read-only view: it shows what Blackbox sees and changes nothing. Open the "
                       "dashboard on the machine itself to change it."),
    "caller_unverified": ("Blackbox could not tell which program is asking, or whether it is an agent's, so it may not "
                          "use this."),
    "agent_not_trusted": ("This agent name is bound to another program, or is not registered yet (only the person's own "
                          "programs, with the owner key, register a name). Register it with one check by the same program "
                          "through the owner's client; a name another program has is freed with `blackbox forget-agent`."),
    "approval_denied": "The person said no to this change.",
    "approval_expired": "Nobody answered the request for confirmation in time.",
    "not_found": "There is no such item, or no such route.",
    "invalid_request": "The request is not what this operation takes; check its fields.",
    "query_limit": "The question would read too much of the threat graph; ask for less.",
    "too_large": "The request is larger than the engine reads.",
    "rate_limited": "Too many requests; wait and try again.",
    "graph_unavailable": "The local threat graph could not be read right now; try again shortly.",
    "internal": "The engine failed, or does not serve this operation yet.",
    "engine_not_running": "Nothing answers where the engine should be: Blackbox is not running, or not installed.",
    "engine_timeout": "The engine took the request but did not answer in time.",
    "engine_connection_lost": "The connection to the engine ended without a full answer; it may or may not have acted.",
    "blocked": "Blackbox's verdict on this action was block, so the client did not run it.",
    "idempotency_key_reused": ("This Idempotency-Key was already sent with another change (another body or another "
                               "operation). A key names ONE change: send a new key for a new change."),
    "addon_unavailable": ("An add-on installed beside Blackbox did not answer as it should (it failed, answered too "
                          "much or took too long). Blackbox itself is fine; try again, or update the add-on."),
    "conversation_text_off": ("The person has not let this program read conversation text (their messages, the agent's "
                              "replies and tool output around a finding). Only the person can allow it, in Blackbox's "
                              "settings, and it is a consent setting, not a lock against their own programs."),
}
#: The codes a caller may retry as they are.
RETRYABLE = frozenset({"engine_unavailable", "engine_starting", "rate_limited", "graph_unavailable"})
#: The seconds an ``engine_starting`` answer asks the caller to wait (its ``Retry-After``). WHY 1: an engine reads its
#: settings and publishes its port within a second or two of starting; a longer wait only delays the first screen.
STARTING_RETRY_AFTER_SECONDS = 1


def error_body(code: str, message: str, *, request_id: str, base_url: str,
               details: Optional[Mapping[str, str]] = None, param: str = "") -> ErrorBody:
    """The envelope's body for *code* (one of :data:`CODES`; anything else is ``internal``); *param* names the
    request field refused."""
    code = code if code in CODES else "internal"
    return ErrorBody(code=code, message=message, doc_url=base_url.rstrip("/") + DOC_PATH + code, request_id=request_id,
                     retryable=code in RETRYABLE, details=dict(details or {}), param=param)


__all__ = ["CLIENT_CODES", "CODES", "DESCRIPTIONS", "DOC_PATH", "HELP_CODES", "RETRYABLE", "STARTING_RETRY_AFTER_SECONDS",
           "error_body"]
