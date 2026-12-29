"""``blackbox status``'s Engine section (engine SDK I4, DEC-PENDING-a8f472): the engine's own state, read only through
the bundled engine SDK client; the installation checks after it still work when no engine runs.

Contracts: no engine → said in plain words, None (status goes on reading this install); a program without the owner
key → said, None; an engine that refuses → said with its words, None; the owner's engine → its version, whether the
person stopped it, the changes waiting for them, and the client (status then reads mode and block severity from it).
"""

from __future__ import annotations

from _blackbox_loader import load_blackbox

cli = load_blackbox("cli")
sdk = load_blackbox("kernel.bundled_sdk").client()


class _Owner(sdk.Client):
    running, scope = True, "owner"

    def __init__(self, *, stopped=False, waiting=0, refuse=False):
        self.stopped, self.count, self.refuse = stopped, waiting, refuse
        self.protection = self.approvals = self

    def health(self):
        if self.refuse:
            raise sdk.errors.BlackboxError("the engine is starting", code="engine_unavailable")
        return sdk.Health(state="on", api="v1", engine_version="1.10.0")

    def get(self):
        return sdk.models.ProtectionState(stopped=self.stopped)

    def list(self):   # approvals.list: the changes waiting
        return sdk.Page(tuple(sdk.models.Approval(id=f"a{n}") for n in range(self.count)), None)


def _shown(monkeypatch, capsys, client):
    monkeypatch.setattr(sdk, "connect", lambda **_: client)
    answer = cli._print_engine()
    return answer, capsys.readouterr().out


def test_no_engine_and_no_owner_key_are_said_plainly(monkeypatch, capsys):
    answer, out = _shown(monkeypatch, capsys, type("Down", (), {"running": False, "why_not_running": "not running"})())
    assert answer is None and "not running" in out and "blackbox dashboard" in out
    agent_only = type("NoKey", (sdk.Client,), {"__init__": lambda self: None, "running": True, "scope": "agent"})()
    answer, out = _shown(monkeypatch, capsys, agent_only)
    assert answer is None and "owner key" in out


def test_the_owners_engine_shows_its_version_stop_and_what_waits(monkeypatch, capsys):
    owner = _Owner(stopped=True, waiting=2)
    answer, out = _shown(monkeypatch, capsys, owner)
    assert answer is owner and "version 1.10.0" in out and "STOPPED" in out and "2 change(s)" in out
    answer, out = _shown(monkeypatch, capsys, _Owner())
    assert "protection:        on" in out and "waiting for you" not in out


def test_an_engine_that_refuses_is_said_with_its_words(monkeypatch, capsys):
    answer, out = _shown(monkeypatch, capsys, _Owner(refuse=True))
    assert answer is None and "the engine is starting" in out


def test_status_reads_the_engines_settings_and_never_fails_on_them():
    settings = sdk.models.Settings(mode="audit", block_severity="high")
    reading = type("Reading", (), {"settings": type("S", (), {"get": staticmethod(lambda: settings)})()})()
    assert cli._engine_settings(reading) is settings and cli._engine_settings(None) is None

    def still_reading():
        raise sdk.errors.EngineUnavailable("the settings are still being read", code="engine_unavailable")
    starting = type("Starting", (), {"settings": type("S", (), {"get": staticmethod(still_reading)})()})()
    assert cli._engine_settings(starting) is None   # status falls back to this install's config
