"""An ask an agent writes itself (the v1 ``asks`` write) is shown in Blackbox's words, names the project, and marks the
agent's own text as its claim (review, 1.10 whole-branch, security 9).

Contracts:
- the prompt (``answers.row``'s ``text``) is Blackbox's sentence ("Codex in ~/shop wants to use Docker."), then the
  agent's words quoted and marked as its own, unchecked; ``what`` (Blackbox's) is empty and ``claim`` holds them;
- the held change's words quote the claim the same way, never as Blackbox's;
- ``shields.front.request_permission`` hands the agent's text to the shield as the claim, never as ``what``.
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox import shields
from plugins.blackbox.shields.files.sandbox.permissions import answers, requests

CLAIM = "build the image for the release"


@pytest.fixture(autouse=True)
def fresh(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    requests.reset()
    yield
    requests.reset()


def _claimed():
    # Now, not a fixed time: the answer path reads the open requests at the real clock.
    return requests.raise_request("docker", "codex", "codex:s1", "~/shop", "", now=time.time(), claim=CLAIM)


def test_the_prompt_is_blackboxs_sentence_with_the_agents_words_marked_as_its_claim():
    row = answers.row(_claimed())
    assert row["what"] == "" and row["claim"] == CLAIM
    assert row["text"] == f'Codex in ~/shop wants to use Docker. It says: "{CLAIM}" (its own words: Blackbox did not check them).'


def test_a_held_allow_quotes_the_claim_as_the_agents():
    request = _claimed()
    [words] = answers.weakening({"id": request.id, "choice": "once"})
    assert str(words) == f'Let Codex in ~/shop use Docker once (it says: "{CLAIM}")'


def test_the_front_hands_the_agents_text_to_the_shield_as_a_claim(monkeypatch):
    asked = []
    monkeypatch.setattr(shields.front.permissions, "ask", lambda *args, **kwargs: asked.append((args, kwargs)) or False)
    monkeypatch.setattr(shields.front, "open_asks", lambda: ())
    shields.front.request_permission("docker", agent="codex", what=CLAIM, pid=42, folder="/Users/me/shop",
                                     instance="codex:s1")
    [(args, kwargs)] = asked
    assert args == ("docker", "codex", "codex:s1", "/Users/me/shop", "", 42) and kwargs == {"claim": CLAIM}
