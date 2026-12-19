"""Each agent's sandbox profile carries a digest of its OWN (LOOP-003, review of the smart local
ports): Linux names an agent's launches (cgroup scopes) by that digest and lets an agent reach the
servers of its own launches only. Grouped by the profile text alone, two different agents on the
same (default) settings shared it, so Claude Code's dev server answered Codex and the other way.

Contracts: two agents with IDENTICAL allowances get different digests, the same agent always the
same one, and the shared everywhere profile (no agent) keeps the text's own digest.
"""

from __future__ import annotations

from plugins.blackbox.shields.files.sandbox import profiles
from plugins.blackbox.shields.files.sandbox.permissions.model import Allowances
from plugins.blackbox.shields.files.sandbox.places import build


def _places(tmp_path):
    return build([], [], [], str(tmp_path / "canary"), is_folder=lambda _path: True)


def test_two_agents_on_identical_settings_never_share_a_digest(tmp_path):
    same = Allowances(lifted=frozenset({"clipboard"}))
    claude = profiles.render_signed(_places(tmp_path), same, "claude-code")
    codex = profiles.render_signed(_places(tmp_path), same, "codex")
    assert claude.splitlines()[2:] == codex.splitlines()[2:], "the same rules"
    digest_of = lambda text: text.splitlines()[1].rsplit("sha256:", 1)[1]
    assert digest_of(claude) != digest_of(codex), "each agent's launches are its own"
    assert digest_of(claude) == digest_of(profiles.render_signed(_places(tmp_path), same, "claude-code")), "stable per agent"
    everywhere = profiles.render_signed(_places(tmp_path), same)
    assert digest_of(everywhere) not in (digest_of(claude), digest_of(codex)), "the shared profile is no agent's"
