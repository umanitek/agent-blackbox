"""One plan poll renders each sandbox profile once (BB-324).

The root helper asks for File Shield's watch plan about every 2 s, and each answer renders every
agent's profile. On a 2-CPU machine during the first threat-graph download that was half of all the
dashboard's work, in the process that answers the agents' hooks, and their calls were refused for
lack of time. Each profile was rendered twice (the second time only to add its digest line), and a
Linux render read the whole placeholder table from disk several times.

Contracts: a signed profile takes one render and reads exactly as the two-render form did; one
Linux render reads the placeholder table a fixed number of times, however many files it closes.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import profiles
from plugins.blackbox.shields.files.sandbox.permissions.model import Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform import macos, unsupported
from plugins.blackbox.shields.files.sandbox.platform.linux import agent_placeholders, placeholders, probe, profile


@pytest.mark.parametrize("agent", ["", "claude-code"])
@pytest.mark.parametrize("system", [macos, profile, unsupported], ids=["macos", "linux", "unsupported"])
def test_a_signed_profile_is_rendered_once_and_reads_as_before(tmp_path, monkeypatch, system, agent):
    monkeypatch.setattr(probe, "probe", lambda *args, **kwargs: {})
    places = build([], [], [], str(tmp_path / "canary"), is_folder=lambda _path: True)
    same = Allowances(lifted=frozenset({"clipboard"}))
    plain = system.render(places, allowances=same)
    marker = profiles.digest(f"agent {agent}\n{plain}" if agent else plain)
    before = system.render(places, f"sha256:{marker}", same)
    renders = []
    monkeypatch.setattr(profiles.platform, "render", lambda *args, **kwargs: renders.append(1) or system.render(*args, **kwargs))
    assert profiles.render_signed(places, same, agent) == before
    assert len(renders) == 1


def test_a_linux_render_reads_the_placeholder_table_once_not_once_a_file(tmp_path, monkeypatch):
    home = str(tmp_path.resolve())
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("HERMES_HOME", f"{home}/.hermes")
    places = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("claude-code",)))
    assert len(placeholders.every(places, home)[1]) > 5, "several files to give a placeholder"
    reads, forms = [], agent_placeholders.forms
    monkeypatch.setattr(agent_placeholders, "forms", lambda home: reads.append(1) or forms(home))
    lines = profile.placeholder_lines(places, home)
    assert any(line.startswith("placeholder ") for line in lines)
    assert len(reads) == 2, "which files are wanted, and what they hold"
