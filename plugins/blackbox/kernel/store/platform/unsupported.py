"""Any other system: no way to tell who listens on a port is wired in, so the answer is always
"could not tell" (None) — the reader then refuses the front unless it can check its challenge
answer, never trusts it blind (LES-160: an explicit not-supported value the caller sees)."""

from __future__ import annotations

from typing import Optional


def listening_uid(port: int) -> Optional[int]:
    """Not supported here: always None."""
    return None
