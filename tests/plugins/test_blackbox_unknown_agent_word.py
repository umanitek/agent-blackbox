"""One word for an agent Blackbox could not name, on every surface (1.10 whole-branch re-check, item 5).

The kernel's word is ``kernel.agent_hosts.UNKNOWN_AGENT`` ("An AI agent"), and the read-only viewer keeps only that
word (``engine.viewer.names.agent_name``: any other name becomes "a custom agent"). The sandbox's asks had their own
"An agent" (``permissions.answers``), and so did the terminal-grants alert, an ask's event summary and the File
Shield page, so an unnamed agent's ask read "a custom agent" in the read-only view. Every surface now takes the
kernel's word, and an ask's event summary names the agent by its product name ("Claude Code"), never its raw id.
"""

from __future__ import annotations

import json

import pytest

from plugins.blackbox.engine.viewer import names as viewer_names
from plugins.blackbox.kernel import agent_hosts, event_log
from plugins.blackbox.shields.files import alerts, sandbox
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import requests
from plugins.blackbox.shields.files.sandbox.terminal_grants import TerminalGrants

UNKNOWN = agent_hosts.UNKNOWN_AGENT
PAGE = sandbox.__file__.rsplit("/sandbox/", 1)[0] + "/page/"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "shop").mkdir()
    requests.reset()
    yield real
    requests.reset()


def test_an_unnamed_agents_ask_uses_the_kernels_word_and_the_viewer_keeps_it():
    request = requests.raise_request("docker", "", "", "shop", "Docker")
    row = permissions.answers.row(request)
    assert row["agent_name"] == UNKNOWN and row["text"].startswith(f"{UNKNOWN} in shop wants to use Docker")
    assert permissions.answers.asker(request).startswith(UNKNOWN)
    assert viewer_names.agent_name(row["agent_name"]) == UNKNOWN, "never 'a custom agent' for Blackbox's own word"
    [alert] = [each for each in alerts.alerts() if each["kind"] == "permission-request"]
    assert alert["text"].startswith(f"{UNKNOWN} wants to use Docker.")


def test_the_terminal_grants_alert_for_an_unnamed_agent_uses_the_kernels_word(monkeypatch):
    found = TerminalGrants(agent="", terminal="Terminal", grants=("accessibility",), ts=1.0)
    monkeypatch.setattr(sandbox.terminal_grants, "held", lambda: [found])
    [alert] = [each for each in alerts.alerts() if each["kind"] == "terminal-grants"]
    assert alert["text"].startswith(f"{UNKNOWN} inherits Accessibility from Terminal")


@pytest.mark.parametrize("agent,named", [("claude-code", "Claude Code"), ("", UNKNOWN)])
def test_an_asks_event_names_the_agent_by_its_product_name_or_the_kernels_word(agent, named):
    requests.raise_request("docker", agent, "s-1" if agent else "", "shop", "Docker")
    [event] = [row for row in event_log.after("").items if row["kind"] == "ask.waiting"]
    assert event["summary"] == f"{named} asks for docker"


def test_the_file_shield_page_takes_the_kernels_word_from_its_content_and_falls_back_to_it():
    """The page is a static file: its word comes from its own content.json, and when that can not be read, from its
    one fallback (never a blank name). Both are held here to the kernel's word, and the page spells no other."""
    with open(PAGE + "content.json", encoding="utf-8") as handle:
        assert json.load(handle)["unknown_agent"] == UNKNOWN
    with open(PAGE + "files.html", encoding="utf-8") as handle:
        page = handle.read()
    assert f'var UNKNOWN_AGENT = "{UNKNOWN}";' in page and "unknown_agent || UNKNOWN_AGENT" in page
    assert page.count(UNKNOWN) == 1 and '"An agent"' not in page
