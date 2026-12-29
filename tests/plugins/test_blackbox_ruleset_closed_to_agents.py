"""The local rule map (``ruleset.json``) is closed to agents, reads included (decided after the 1.10 review).

``ruleset.json`` holds every rule this machine judges by. An agent that reads it learns the whole local map at
once, which is what the engine's rate-limited lookup (``threats.lookup`` for an agent caller) exists to prevent. It is
now one of the kernel's closed records (``kernel.protected_defaults.CLOSED_RECORDS``), so the hooks refuse an agent's
read and every sandbox profile denies it. The engine reads it in its own process and is not affected.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection.paths import guard_secrets
from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.ruleset import disk_cache
from plugins.blackbox.shields.files import mode as files_mode, sandbox

@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "bb").mkdir()
    return real


def test_the_rule_map_is_one_of_the_closed_records_where_the_ruleset_writes_it(home):
    assert any(home.joinpath("bb", *parts) == disk_cache._cache_path() for parts in protected_defaults.CLOSED_RECORDS)


def test_the_hooks_refuse_an_agents_read_of_the_rule_map(home):
    rules = home / "bb" / "ruleset.json"
    rules.write_text('{"rules": {}}', encoding="utf-8")
    for tool, call in (("terminal", {"command": f"cat {rules}"}), ("terminal", {"command": f"python3 -c 'open(\"{rules}\").read()'"}),
                       ("read_file", {"path": str(rules)})):
        assert guard_secrets.reads_a_secret(tool, call) == guard_secrets.EVIDENCE, call


def test_every_sandbox_profile_denies_the_rule_map(home):
    policy = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    assert str(home / "bb" / "ruleset.json") in policy.denied_folders
