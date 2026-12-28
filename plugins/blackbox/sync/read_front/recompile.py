"""Lookups answer again after the front was away: ``blackbox read-front recompile`` (BB-249).

A rule generation keeps the store address it was compiled with. One compiled while the front could not be used
keeps "no store", so every lookup stays could-not-tell after the front is back, until the rules are compiled again.
The installer runs this once its rollback has the node and the front running; it is the last step of "the machine
is as it was", so it ends with a real lookup, never with "compiled".

Usage::

    "$HERMES_BIN" blackbox read-front recompile --wait 60     # exit 0: lookups answer; 1: why not, on stderr
"""

from __future__ import annotations

import time

from ... import ruleset
from ...kernel.config import load_blackbox_config, reads_graph_directly
from ...kernel.dkg_client import DkgClient, DkgError

#: A package no graph lists: the lookup that proves the store is asked and answers.
_PROBE_PACKAGE = ("npm", "blackbox-lookup-probe", "0.0.0")
_PAUSE_SECONDS = 1.0
#: How long one lookup may take on a store that has just started, on top of the pause between lookups.
_ANSWER_SECONDS = 10.0


def compile_again(wait: float) -> str:
    """Wait up to *wait* seconds for the store to answer Blackbox's readers, compile the rules, and look one package
    up; "" when that lookup was answered, else why not (the last good rules stay in place)."""
    cfg = load_blackbox_config()
    client = DkgClient.for_config(cfg)
    deadline = time.monotonic() + wait
    while why := ruleset.store_not_answering(client, cfg):
        if time.monotonic() >= deadline:
            return why
        time.sleep(_PAUSE_SECONDS)
    if reads_graph_directly(cfg):
        return ""   # nothing is compiled: every lookup asks the store that just answered
    try:
        rules = ruleset.refresh(cfg, client, force_query=True)
    except (ruleset.RulesetRefreshUnavailable, ruleset.RulesetRefreshIncomplete, DkgError) as exc:
        return f"the rules could not be compiled again ({exc})"
    return _first_answer(rules, max(deadline, time.monotonic() + ruleset.live.lookup.RETRY_AFTER_SECONDS + _ANSWER_SECONDS))


def _first_answer(rules: ruleset.Ruleset, deadline: float) -> str:
    """"" once a lookup is answered before *deadline*, else the last reason. WHY more than one try: after an outage the
    lookups ask the store again only every ``RETRY_AFTER_SECONDS``, so the first one here may be refused unasked."""
    while not (answer := rules.dependency_rules([_PROBE_PACKAGE])).known:
        if time.monotonic() >= deadline:
            return answer.reason
        time.sleep(_PAUSE_SECONDS)
    return ""
