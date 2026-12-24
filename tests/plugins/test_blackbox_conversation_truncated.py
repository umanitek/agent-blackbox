"""A finding's kept conversation says when Blackbox cut it short (FindingConversation.truncated).

The contract's ``truncated`` means the kept text was cut when it was recorded. Blackbox cuts it itself, keeping the
last 16 turns, each at most 3,000 characters, and the input and result at most 6,000. But the flag was set only
when the caller already said so, so it was always false, a broken contract.

Contracts for ``audit.findings._bounded_context``, the one place that bounds the kept conversation:
* more turns than it keeps, a turn longer than its cap, or an input or result longer than its cap: ``truncated`` True;
* a conversation kept whole: no ``truncated``;
* a caller's own ``truncated`` still counts.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.audit import findings


def _turns(count: int, text: str = "hello") -> list:
    return [{"role": "user", "text": f"{text} {n}"} for n in range(count)]


@pytest.mark.parametrize("context", [
    {"turns": _turns(findings._CONTEXT_MAX_TURNS + 1)},
    {"turns": [{"role": "user", "text": "x" * (findings._CONTEXT_TURN_CHARS + 10)}]},
    {"turns": _turns(1), "input": "y" * (findings._CONTEXT_FIELD_CHARS + 10)},
    {"turns": _turns(1), "result": "z" * (findings._CONTEXT_FIELD_CHARS + 10)},
], ids=["too-many-turns", "a-long-turn", "a-long-input", "a-long-result"])
def test_a_conversation_cut_when_kept_says_so(context):
    assert findings._bounded_context(context).get("truncated") is True


def test_a_conversation_kept_whole_does_not_say_cut():
    assert "truncated" not in findings._bounded_context({"turns": _turns(3), "input": "ls", "result": "ok"})


def test_a_callers_own_cut_still_counts():
    assert findings._bounded_context({"turns": _turns(1), "truncated": True}).get("truncated") is True
