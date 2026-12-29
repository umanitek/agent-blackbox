"""The engine SDK has no agent session until the engine records one (engine SDK review, must-fix: ``agent.session``
was a no-op — the clients sent ``session`` on a check, but the v1 check never read it and the engine recorded nothing
a session could group; it comes back with the activity trail that records SDK checks).

Contracts:
- the Python agent client (``bb.agent(name)``, plain and async) has no ``session``;
- its check sends no ``session`` field: the body is the tool, its arguments, the folder and the agent label;
- the v1 contract's ``CheckRequest`` (the engine's record and the spec built from it) has no ``session``.
"""

from __future__ import annotations

import asyncio
import dataclasses
import sys
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "sdk" / "python"
if str(SDK) not in sys.path:
    sys.path.insert(0, str(SDK))

import blackbox
from blackbox.testing import FakeEngine

from plugins.blackbox.engine import contract, models


@pytest.fixture()
def fake(monkeypatch):
    for name in ("BLACKBOX_HOME", "BLACKBOX_PORT", "HTTP_PROXY", "http_proxy"):
        monkeypatch.delenv(name, raising=False)
    with FakeEngine() as engine:
        yield engine


def test_the_agent_client_has_no_session_and_its_check_sends_none(fake):
    agent = fake.connect(as_agent=True).agent("my-bot")
    assert not hasattr(agent, "session")
    agent.check("http", {"url": "https://example.invalid"}, cwd="/work")
    assert fake.checked == [{"tool": "http", "args": {"url": "https://example.invalid"}, "cwd": "/work",
                             "agent": "custom:my-bot"}]


def test_the_async_agent_client_has_no_session(fake):
    async def run():
        agent = (await blackbox.connect_async(home=fake.home, as_agent=True)).agent("my-bot")
        assert not hasattr(agent, "session")
        await agent.check("bash", {"command": "ls"})

    asyncio.run(run())
    assert ["session" in body for body in fake.checked] == [False]


def test_the_contracts_check_request_has_no_session():
    assert "session" not in {item.name for item in dataclasses.fields(models.CheckRequest)}
    check_request = contract.openapi_document()["components"]["schemas"]["CheckRequest"]
    assert "session" not in check_request["properties"]
