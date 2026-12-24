"""Comparing a secret a caller presents (a token, a proof, a signature, a nonce) with the one expected: the ONE way.

WHY one function: ``hmac.compare_digest`` raises ``TypeError`` on a ``str`` holding a character outside ASCII, so
every route that compared a presented text as it came answered 500 to such a value instead of refusing it. Text is
compared as UTF-8 bytes here (lone surrogates passed through, so a JSON body's ``"\\ud800"`` is compared too), in
constant time, and an absent expected secret never matches — not even an absent presented one.

Usage::

    same_secret(request.headers.get(TOKEN_HEADER, ""), expected_token)   # True only when they are equal
"""

from __future__ import annotations

import hmac


def same_secret(presented: str, expected: str) -> bool:
    """True when *presented* equals *expected*, compared in constant time as bytes; False when *expected* is empty."""
    return bool(expected) and hmac.compare_digest(str(presented).encode("utf-8", "surrogatepass"),
                                                  str(expected).encode("utf-8", "surrogatepass"))


__all__ = ["same_secret"]
