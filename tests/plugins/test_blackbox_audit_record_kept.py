"""``audit.record`` says whether its row was kept (the unreadable-settings review's fix): a caller that marks something
as told once it is in the log (``shields.modes``) must know a failed write, while the hook path stays fail-open (it
never raises).

Contracts: a row written answers True; a log that can not be written answers False and raises nothing.
``HERMES_HOME``/``BLACKBOX_HOME`` are per-test temp folders (root conftest).
"""

from __future__ import annotations

from _blackbox_loader import load_blackbox

FINDING = {"identifier": "blackbox-test-kept", "category": "self-protection", "severity": "high", "title": "kept?",
           "tool_name": "blackbox-settings", "confirmed": True, "source": "custom"}


def test_a_row_written_answers_true():
    assert load_blackbox("audit").record(event="test.kept", findings=[FINDING], detail={"shield": "x"}) is True


def test_a_log_that_can_not_be_written_answers_false_and_raises_nothing(monkeypatch):
    log_store = load_blackbox("audit.log_store")

    def full(*_args, **_kwargs):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(log_store, "_append_jsonl", full)
    assert load_blackbox("audit").record(event="test.kept", findings=[FINDING], detail={"shield": "x"}) is False
