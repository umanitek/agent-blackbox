from blackbox.models import Verdict
from blackbox.testing import FakeEngine

with FakeEngine() as engine:
    engine.script_check(Verdict(decision="block", message="Blocked by the test engine."))
    bb = engine.connect()
    print("check:", bb.check("bash", {"command": "ls"}).decision)

    engine.hold_changes = True
    engine.answer_held = "approved"
    change = bb.settings.update(mode="audit")
    print("held for the person:", change.approval.state)
    print("after the yes:", change.wait(timeout=5).value.mode)

    engine.fail_next("settings.get")
    print("read, retried once:", bb.settings.get().mode)
