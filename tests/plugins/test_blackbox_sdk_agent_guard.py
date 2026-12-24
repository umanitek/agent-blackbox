"""``Agent.guard`` (the Python client's ``agent.py``) checks a call with the arguments the function really runs with.

Contracts (the whole-branch code-quality review of the engine SDK, its security finding on the guard):
- a parameter the caller left out is checked with its default value: ``def run(command="rm -rf ~")`` called as
  ``run()`` is checked as ``{"command": "rm -rf ~"}`` and blocked by a rule on that command (it was checked as ``{}``);
- ``**kwargs`` arrive at the top level of the check's arguments, never nested under the parameter's name;
- a guarded method never sends ``self`` (or a classmethod's ``cls``) as an argument;
- an async guarded function is checked with its defaults too;
- a keyword argument named like one of the function's own parameters (``run(command, /, **options)`` called as
  ``run("rm -rf ~", command="ls")``, or ``*args`` beside ``args=``) is refused (``Blocked``) before any check and
  before the call: flattened to the top level it would hide what runs.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk" / "python"
if str(SDK) not in sys.path:
    sys.path.insert(0, str(SDK))

from blackbox import errors, models
from blackbox.testing import FakeEngine


@pytest.fixture()
def fake(monkeypatch):
    for name in ("BLACKBOX_HOME", "BLACKBOX_PORT", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    with FakeEngine() as engine:
        yield engine


def test_a_default_argument_is_checked_and_its_shell_call_blocked(fake):
    fake.script_check(models.Verdict(decision="block", reason="a rule on rm -rf ~"))
    agent = fake.connect(as_agent=True).agent("my-bot")
    ran = []

    @agent.guard(tool="bash")
    def run(command: str = "rm -rf ~", *, cwd: str = "/") -> None:
        ran.append(command)

    with pytest.raises(errors.Blocked):
        run()
    assert ran == []
    assert fake.checked[-1]["args"] == {"command": "rm -rf ~", "cwd": "/"}


def test_keyword_arguments_arrive_at_the_top_level(fake):
    agent = fake.connect(as_agent=True).agent("my-bot")

    @agent.guard(tool="bash")
    def run(*, verbose: bool = False, **options: object) -> str:
        return "ran"

    assert run(command="ls", timeout=3) == "ran"
    assert fake.checked[-1]["args"] == {"verbose": False, "command": "ls", "timeout": 3}


def test_a_guarded_method_sends_no_self_or_cls(fake):
    agent = fake.connect(as_agent=True).agent("my-bot")

    class Shell:
        @agent.guard(tool="bash")
        def run(self, command: str) -> str:
            return command

        @classmethod
        @agent.guard(tool="bash")
        def run_class(cls, command: str) -> str:
            return command

    assert Shell().run("ls") == "ls"
    assert fake.checked[-1]["args"] == {"command": "ls"}
    assert Shell.run_class("pwd") == "pwd"
    assert fake.checked[-1]["args"] == {"command": "pwd"}


def test_an_async_default_argument_is_checked_and_blocked(fake):
    fake.script_check(models.Verdict(decision="block", reason="a rule on rm -rf ~"))
    agent = fake.connect(as_agent=True).agent("my-bot")
    ran = []

    @agent.guard(tool="bash")
    async def run(command: str = "rm -rf ~") -> None:
        ran.append(command)

    with pytest.raises(errors.Blocked):
        asyncio.run(run())
    assert ran == [] and fake.checked[-1]["args"] == {"command": "rm -rf ~"}


def test_a_keyword_argument_that_shadows_a_parameter_is_refused_before_the_call(fake):
    agent = fake.connect(as_agent=True).agent("my-bot")
    ran = []

    @agent.guard(tool="bash")
    def run(command: str, /, **options: object) -> None:
        ran.append(command)

    @agent.guard(tool="bash")
    def run_all(*args: str, **options: object) -> None:
        ran.extend(args)

    checks = len(fake.checked)
    with pytest.raises(errors.Blocked, match="command"):
        run("rm -rf ~", command="ls")
    with pytest.raises(errors.Blocked, match="args"):
        run_all("rm -rf ~", args="ls")
    assert ran == [] and len(fake.checked) == checks   # refused before any check: no verdict to trust
