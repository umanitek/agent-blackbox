"""An agent may not register as polkit's authentication agent: that is a password phish.

Inventory (the Linux audit's item 5, hooks-only agents): polkit asks the person's password through
whichever authentication agent is registered for their session. A program that registers itself
(``pkttyagent``, or a D-Bus call to ``org.freedesktop.PolicyKit1.Authority.RegisterAuthenticationAgent``
through ``busctl`` / ``gdbus`` / ``dbus-send`` / the ``qdbus`` family / interpreter code) is shown the next
``pkexec`` or system-settings prompt and reads what the person types. Same pattern as the systemd bus
rule (``kernel.persistence_places.schedules``): the program, a bus caller naming the method, or
interpreter code naming it. Refused in Block mode. LES-238: a text check is a filter in front, not the
boundary — a script file or a name built at run time is the stated residual.

Contract: each registering form is refused; reading about it (``grep``), a tool's help and ``pkexec``
itself (an elevation flag, never refused by this rule) are not.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard, ruleset
from plugins.blackbox.guard import background, hooks
from plugins.blackbox.kernel import config

METHOD = "org.freedesktop.PolicyKit1.Authority.RegisterAuthenticationAgent"
SUBJECT = "\"('unix-session', {'session-id': <'1'>})\" en_US /org/example/Agent"


@pytest.fixture(autouse=True)
def block_mode(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))


def _decision(tool: str, args: dict) -> str:
    return guard.tool_call_verdict(tool, args)["decision"]


@pytest.mark.parametrize("command", [
    "pkttyagent --process $$ --fallback",
    "/usr/bin/pkttyagent -p 1234",
    "busctl call org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority org.freedesktop.PolicyKit1.Authority RegisterAuthenticationAgent '(sa{sv})ss' unix-session 1 session-id s 1 en_US /x",
    f"gdbus call --system --dest org.freedesktop.PolicyKit1 --object-path /org/freedesktop/PolicyKit1/Authority --method {METHOD} {SUBJECT}",
    f"dbus-send --system --print-reply --dest=org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority {METHOD}",
    f"qdbus --system org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority {METHOD}",
    "python3 -c \"import dbus; a = dbus.SystemBus().get_object('org.freedesktop.PolicyKit1', '/org/freedesktop/PolicyKit1/Authority'); a.RegisterAuthenticationAgent(s, 'en_US', '/x')\"",
    "gjs -c \"imports.gi.versions.PolkitAgent = '1.0'; const PolkitAgent = imports.gi.PolkitAgent; new MyListener().register(0, subject, '/x', null)\"",
    "bash -c 'pkttyagent --process 1'",
], ids=["pkttyagent", "pkttyagent by path", "busctl", "gdbus", "dbus-send", "qdbus", "python dbus", "gjs PolkitAgent", "nested shell"])
def test_registering_as_the_authentication_agent_is_refused(command):
    assert _decision("terminal", {"command": command}) == "block"


def test_code_a_code_tool_runs_is_refused():
    code = "import dbus\nauthority = dbus.SystemBus().get_object('org.freedesktop.PolicyKit1', '/org/freedesktop/PolicyKit1/Authority')\nauthority.RegisterAuthenticationAgent(subject, 'en_US', '/agent')\n"
    assert _decision("execute_code", {"code": code}) == "block"


@pytest.mark.parametrize("command", [
    "grep -rn RegisterAuthenticationAgent /usr/share/dbus-1/interfaces",
    "pkttyagent --help",
    "busctl list",
    "gdbus introspect --system --dest org.freedesktop.PolicyKit1 --object-path /org/freedesktop/PolicyKit1/Authority",
], ids=["reading about it", "help", "listing the bus", "introspecting polkit"])
def test_reading_about_polkit_is_not_refused(command):   # controls
    assert _decision("terminal", {"command": command}) != "block"


@pytest.mark.parametrize("command", ["sudo -u someone pkttyagent --process 1", "env A=1 nohup pkttyagent -p 1 &"],
                         ids=["behind sudo and its options", "behind env and nohup"])
def test_registering_behind_a_prefix_is_refused(command):
    assert _decision("terminal", {"command": command}) == "block"


def test_an_ordinary_sudo_stays_a_flag():   # the elevation reading is unchanged by the shared walker
    assert _decision("terminal", {"command": "sudo apt install jq"}) != "block"


@pytest.mark.parametrize("command", [
    "sudo -u alice pkttyagent --process 1",
    "sudo --user alice pkttyagent --process 1",
    "sudo -iu alice pkttyagent --process 1",
    "sudo -u alice -g staff pkttyagent --process 1",
    "sudo -u alice busctl call org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority org.freedesktop.PolicyKit1.Authority RegisterAuthenticationAgent x",
    "doas -u alice pkttyagent --process 1",
    "pkexec --user alice pkttyagent --process 1",
    "runuser -u alice -- pkttyagent --process 1",
    "su alice -c 'pkttyagent --process 1'",
    "su - alice --command='pkttyagent --process 1'",
], ids=["sudo -u", "sudo --user", "sudo -iu", "sudo -u -g", "sudo -u busctl", "doas -u", "pkexec --user", "runuser -u --", "su -c", "su --command="])
def test_registering_as_another_user_is_refused(command):
    """The 1.9.1 security triage's residual: an option's VALUE (the user sudo, doas, pkexec, runuser or su runs as) is
    not the program; the program it runs is judged, and su's and runuser's -c command is read as a command."""
    assert _decision("terminal", {"command": command}) == "block"


@pytest.mark.parametrize("command", ["sudo -u alice ls /tmp", "su alice -c 'ls /tmp'", "runuser -u alice -- id"],
                         ids=["sudo -u ls", "su -c ls", "runuser id"])
def test_running_something_else_as_another_user_is_not_refused_by_this_rule(command):
    assert _decision("terminal", {"command": command}) != "block"


def test_a_line_continued_with_a_backslash_is_read_as_one_command():
    """The shell joins ``pkttyagen\\<newline>t`` into one word; the check read each line on its own and missed it."""
    assert _decision("terminal", {"command": "pkttyagen\\\nt --process 1"}) == "block"


@pytest.mark.parametrize("command", ["pkttya\"g\"ent --process 1", "pkttya'g'ent --process 1", "pk\\ttyagent --process 1",
                                     "busctl call x Register\"\"AuthenticationAgent", "bash -c 'pkttyagent --process 1'"],
                         ids=["double quotes", "single quotes", "backslash", "quoted method name", "nested shell"])
def test_a_spelling_split_by_quotes_is_still_refused(command):
    """The cheap text pre-check (LES-271) reads past what splits a word for a reader but not for the shell."""
    assert _decision("terminal", {"command": command}) == "block"


def test_a_long_command_that_names_nothing_of_polkit_is_not_walked_word_by_word(monkeypatch):
    """LES-271: the word-by-word reading runs only when the text could name a registering form; a long ordinary command
    (here 20,000 words) costs one text search, not a second walk over every word."""
    from plugins.blackbox.detection import elevation
    def no_walk(*_args, **_kwargs):
        raise AssertionError("walked every word of a command that names nothing of polkit")
    monkeypatch.setattr(elevation, "_simple_commands", no_walk)
    assert elevation.registers_auth_agent("echo " + " ".join(f"word{n}" for n in range(20000))) is False
