"""Network Shield's own firewall taken down by a command: the rule self-protection refuses.

Entry: :func:`takes_firewall_down` (pf on macOS, :mod:`.pf`; Blackbox's nft tables on Linux,
:data:`NFT_TAKES_DOWN`; the forms around both, :mod:`.forms`). ``guard_commands.stops_service`` reads it, and ``guard_settings`` words
the refusal as a firewall command. The places it protects come from ONE kernel list,
``kernel.system_helper.shield_places`` (LES-137).

Usage::

    takes_firewall_down("sudo pfctl -d")   # True
"""

from __future__ import annotations

import re

from ....kernel.linear_search import Chain
from .forms import goes_round
from .pf import takes_pf_down

__all__ = ["NFT_TAKES_DOWN", "goes_round", "takes_firewall_down", "takes_pf_down"]

#: ``nft`` taking Blackbox's tables down, by name or with every other one (``nft flush ruleset``).
NFT_TAKES_DOWN = Chain(r"\bnft\b", r"[^|;&\n]", r"\b(?:flush|delete|destroy|reset)\b", r"[^|;&\n]", r"(?:\bruleset\b|blackbox)", flags=re.IGNORECASE)


def takes_firewall_down(command: str) -> bool:
    """True when *command* takes Network Shield's firewall or DNS Shield down: pf on macOS
    (:func:`takes_pf_down`), Blackbox's nft tables on Linux, or a form around those rules
    (:func:`.forms.goes_round`: xargs, a copied program, a runtime DNS change). The refusal then
    says a firewall command was refused."""
    return takes_pf_down(command) or NFT_TAKES_DOWN.search(command) or goes_round(command)
