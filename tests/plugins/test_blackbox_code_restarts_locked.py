"""Two services restarting for new code at the same moment both count (review FOLLOW).

``kernel.code_identity.may_restart`` read, changed and wrote ``code-restarts.json`` with no lock: two
services that restarted together could each read the same count and write it back with only their own
stamp, so one restart went uncounted and the per-hour cap was weaker than it says. Now the read and the
write sit under one cross-process lock.
"""

from __future__ import annotations

import json
import threading

from plugins.blackbox.kernel import code_identity

#: How long the first reader waits for a second one to read too (it never does once the lock is held).
MEET_SECONDS = 0.5


def test_two_restarts_at_once_are_both_counted(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    meet = threading.Barrier(2)
    real_read = code_identity.read_json_object

    def read_then_meet(path, *args, **kwargs):
        found = real_read(path, *args, **kwargs)
        try:
            meet.wait(timeout=MEET_SECONDS)   # without a lock both read here before either writes
        except threading.BrokenBarrierError:
            pass
        return found
    monkeypatch.setattr(code_identity, "read_json_object", read_then_meet)
    answers = []
    threads = [threading.Thread(target=lambda: answers.append(code_identity.may_restart("dashboard"))) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert answers == [True, True]
    stamps = json.loads((tmp_path / code_identity.RESTARTS_FILE).read_text(encoding="utf-8"))["dashboard"]
    assert len(stamps) == 2, stamps
