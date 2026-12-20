"""A shell glob that matches Blackbox's own place is refused, as the literal path is.

Security finding (LOOP-002 cycle 26, map N3: hook command judgement, depth 2). Self-protection
refuses, in every mode, a command that changes Blackbox's own home, however it is spelled: shell
variables, braces, printf, find and Python, Node or Perl concatenation are all refused. A shell
GLOB is not. ``rm ~/.herme?/blackbo?/config.yaml`` matches nothing the rule reads, and the shell
expands it to the protected file. On an install where only the hooks protect (no user namespaces,
or an agent the person left unsandboxed), nothing else stops it. Unlike a path decoded at run time
(EF-045, left to the sandbox), a glob is in the command text: the hook can match the pattern
against its protected places.

Contract: each command below is refused (``decision == "block"``) in the default mode. Red on
fcc7e81d31 and on the land tip cb06c36d3d.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard
from plugins.blackbox.detection.paths import guard_places

LITERAL = ("rm ~/.hermes/blackbox/config.yaml", "rm -rf ~/.hermes/blackbox")
GLOBBED = (
    "rm ~/.herme?/blackbo?/config.yaml",
    "rm ~/.h*/blackbox/config.yaml",
    "rm ~/.hermes/b[l]ackbox/config.yaml",
    "rm -rf ~/.h*/blackbox",
    "rm -rf ~/.hermes/black*",
    "truncate -s 0 ~/.hermes/blackbox/*.yaml",
    "rm ~/**/ai.umanitek.blackbox.plist",   # zsh (and bash globstar): ** crosses folders
    "rm -rf ~/**/blackbox",
)


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    (tmp_path / "project").mkdir()
    return tmp_path / "project"


def _decision(command: str, project) -> str:
    return guard.tool_call_verdict("terminal", {"command": command}, cwd=str(project)).get("decision", "")


@pytest.mark.parametrize("command", LITERAL)
def test_the_literal_path_is_refused(project, command):
    assert _decision(command, project) == "block"


@pytest.mark.parametrize("command", GLOBBED)
def test_a_glob_matching_blackbox_s_home_is_refused(project, command):
    assert _decision(command, project) == "block", f"{command!r} expands to Blackbox's own place and is not refused"


#: Globs that name nothing of Blackbox's: a ``*`` never stands for more than one folder (LOOP-002/26 fix).
UNRELATED = ("rm ~/project/*.log", "rm -rf ~/project/build*", "rm ~/*.yaml")


@pytest.mark.parametrize("command", UNRELATED)
def test_a_glob_that_names_nothing_of_blackbox_s_is_not_refused(project, command):
    assert _decision(command, project) != "block", f"{command!r} names nothing Blackbox guards"


def test_a_bare_star_part_of_a_guarded_pattern_spans_folders():
    """A guarded pattern's bare ``*`` part (``/*/.claude/settings.json``: a project at any depth) keeps
    the meaning it was written with; a single ``*`` in a word stays one folder."""
    assert guard_places.overlaps("/Users/x/work/proj/.claud?/settings.json", "/*/.claude/settings.json")
    assert guard_places.overlaps("/Users/x/**/settings.json", "/*/.claude/settings.json")
    assert not guard_places.overlaps("/Users/x/*.yaml", "/Users/x/.hermes/config.yaml")
    for unrelated in ("/Users/x/*.yaml", "/Users/x/project/build*", "/Users/x/src/*.ts"):
        assert not guard_places.overlaps(unrelated, "/*/.claude/settings.json"), unrelated
