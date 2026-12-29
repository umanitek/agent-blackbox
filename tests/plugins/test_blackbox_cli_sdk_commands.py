"""Every ``blackbox`` command that reaches the engine through the bundled SDK, run end to end against the SDK's own
FakeEngine (BB-LINUX-155): approve, stop, start, forget-agent, accept-listing, lookup, status's engine part and sync.

Each command runs from its own entry, through the real bundled client, over HTTP to the fake. The test holds that it
made the engine operations it exists for (the fake records each) and did not fail on a name the SDK no longer has.

WHY: ``blackbox approve`` crashed at the 1.10.0 final tip ("'Approvals' object has no attribute 'waiting'"). The 1.10
namespace layout renamed ``approvals.waiting`` to ``approvals.list``, and the command's tests drove a hand-written
stand-in that still had the old name. A renamed or moved call now fails here, against the client the plugin ships.
The second guard holds every hand-written stand-in the command tests use to the real namespaces' names.
"""

from __future__ import annotations

import argparse
import importlib
import inspect
import io

import pytest

from plugins.blackbox import cli
from plugins.blackbox.approvals import accept_listing_command, approve_command, forget_agent_command, stop_command
from plugins.blackbox.chat import lookup_command
from plugins.blackbox.kernel import bundled_sdk
from plugins.blackbox.sync.background import person

from _fake_approvals import FakeApprovals, FakeOwner

SDK = bundled_sdk.client()
testing = importlib.import_module(SDK.__name__ + ".testing")


class Tty:
    """The person's terminal: what they type, and what was shown."""

    def __init__(self, typed: str = "") -> None:
        self._typed, self.shown = io.StringIO(typed), io.StringIO()

    def readline(self) -> str:
        return self._typed.readline()

    def write(self, text: str) -> int:
        return self.shown.write(text)

    def flush(self) -> None:
        pass

    def __enter__(self) -> Tty:
        return self

    def __exit__(self, *_: object) -> None:
        pass


@pytest.fixture(scope="module")
def engine():
    with testing.FakeEngine() as fake:
        yield fake


@pytest.fixture
def fake(engine, monkeypatch):
    """The module's fake, its changes applied at once, and every way a command connects pointed at it."""
    engine.hold_changes = False
    monkeypatch.setattr(bundled_sdk, "connect", lambda: engine.connect())
    monkeypatch.setattr(SDK, "connect", lambda **_: engine.connect())
    monkeypatch.setattr(approve_command, "_sudo", lambda argv, tty: 0)   # nothing reaches the real sudo
    return engine


def _made(fake, before: int) -> list[str]:
    return [operation for operation, _scope in fake.calls[before:]]


def _terminal(monkeypatch, tty: Tty) -> None:
    for module in (approve_command, stop_command, accept_listing_command):
        monkeypatch.setattr(module, "open_terminal", lambda *_: tty, raising=False)


def test_blackbox_approve_lists_what_waits_through_the_engine(fake, monkeypatch):
    tty, before = Tty(), len(fake.calls)
    _terminal(monkeypatch, tty)
    assert approve_command.cmd_approve(argparse.Namespace()) == 0, tty.shown.getvalue()
    assert "approvals.waiting" in _made(fake, before) and "Nothing is waiting" in tty.shown.getvalue()


def test_blackbox_approve_asks_about_a_held_change_and_asks_the_engine_to_confirm_it(fake, monkeypatch):
    fake.hold_changes = True
    held = fake.connect().shields.files.remove("~/Private/cli-approve")
    assert not held.applied
    tty, before = Tty("y\n"), len(fake.calls)
    _terminal(monkeypatch, tty)
    approve_command.cmd_approve(argparse.Namespace())   # the fake serves no challenge: not confirmed (1)
    asked = [operation for operation in _made(fake, before) if operation.startswith("approvals.")]
    assert asked == ["approvals.waiting", "approvals.challenge"], (asked, tty.shown.getvalue())
    assert "Approve this change?" in tty.shown.getvalue()


def test_blackbox_stop_and_start_set_the_engines_stop(fake, monkeypatch, capsys):
    tty, before = Tty(), len(fake.calls)
    _terminal(monkeypatch, tty)
    fake.answer("protection.set", SDK.models.ProtectionState(stopped=True, since=1.0))   # the engine's answer to a Stop
    assert stop_command.cmd_stop(argparse.Namespace()) == 0, tty.shown.getvalue()
    fake.answer("protection.set", SDK.models.ProtectionState(stopped=False))
    assert stop_command.cmd_start(argparse.Namespace()) == 0
    assert _made(fake, before).count("protection.set") == 2, (tty.shown.getvalue(), capsys.readouterr().out)


def test_blackbox_forget_agent_asks_the_engine_to_forget_the_binding(fake, capsys):
    before = len(fake.calls)
    forget_agent_command.cmd_forget_agent(argparse.Namespace(name="my-tool"))
    assert "agents.forget" in _made(fake, before), capsys.readouterr().out


def test_blackbox_accept_listing_sends_the_engines_accept(fake, monkeypatch):
    tty, before = Tty(), len(fake.calls)
    _terminal(monkeypatch, tty)
    accept_listing_command.cmd_accept_listing(argparse.Namespace())
    assert "threats.accept_listing" in _made(fake, before), tty.shown.getvalue()


def test_blackbox_lookup_asks_the_engine_and_answers_listed_or_not(fake, capsys):
    before = len(fake.calls)
    code = lookup_command.cmd_lookup(argparse.Namespace(value="example.invalid"))
    shown = capsys.readouterr().out
    assert "threats.lookup" in _made(fake, before) and "lookup failed" not in shown, shown
    assert code in (lookup_command.LISTED, lookup_command.NOT_LISTED), shown


def test_blackbox_status_reads_the_engines_state_settings_findings_and_rules(fake, capsys):
    before = len(fake.calls)
    bb = cli._print_engine()
    assert bb is not None, capsys.readouterr().out
    assert cli._engine_settings(bb) is not None and isinstance(cli._findings_count(bb), int)
    assert "could not tell" not in lookup_command.rules_from_engine(bb)
    made = _made(fake, before)
    for operation in ("health.get", "protection.get", "approvals.waiting", "settings.get", "findings.recent",
                      "threats.status"):
        assert operation in made, (operation, made, capsys.readouterr().out)


def test_blackbox_sync_runs_the_sync_in_the_engine_and_follows_its_job(fake, capsys):
    fake.answer("threats.sync", SDK.models.Job(id="job-sync", kind="sync", state="done"))
    before = len(fake.calls)
    assert person._through_engine(argparse.Namespace(timeout=5, require_rules=False)) == 0, capsys.readouterr().out
    assert "threats.sync" in _made(fake, before)


#: Each hand-written stand-in, the owner client's namespace it stands in for, and its calls of it (FakeOwner is the
#: owner client's protection and threats at once).
STAND_INS = [(FakeApprovals, "approvals", None), (FakeOwner, "protection", {"set"}), (FakeOwner, "threats", {"accept_listing"})]


@pytest.mark.parametrize("stand_in, real, calls", STAND_INS, ids=[f"{s.__name__}-{r}" for s, r, _ in STAND_INS])
def test_each_hand_written_stand_in_answers_only_to_names_the_real_namespace_has(stand_in, real, calls):
    """A stand-in a command test drives answers only to names the bundled SDK's namespace really has, so a renamed
    call can not pass the command's tests while it fails on a real engine. *calls*: the stand-in's calls of that
    namespace (None: every public method it has)."""
    namespace = getattr(SDK.Client(None), real)   # the owner client's own namespace (no engine is asked)
    public = {name for name, _ in inspect.getmembers(stand_in, inspect.isfunction) if not name.startswith("_")}
    missing = sorted(name for name in (public if calls is None else calls) if not hasattr(namespace, name))
    assert not missing, f"{stand_in.__name__} answers {missing}, which the SDK's bb.{real} does not have"
