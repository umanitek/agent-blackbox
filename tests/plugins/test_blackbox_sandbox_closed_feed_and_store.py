"""The notifications feed and the local graph node's store are closed to agents' READS too (1.10 whole-branch re-check
R1 and R2; the class of E1, DEC-385 and DEC-387).

* R1: ``$BLACKBOX_HOME/notifications/feed.jsonl`` keeps the last 500 notices about every agent (titles, bodies, the
  agent and its project). It is now a kernel closed record (``kernel.protected_defaults.AGENT_NOTICES`` in
  ``CLOSED_RECORDS``), and the feed takes its folder from it. Its one writer and readers are the dashboard process,
  the notifier and a companion app through it: all outside the sandbox.
* R2: every node home (``kernel.config.node_homes()``: the recorded ``dkg_home`` and the fallback) was closed to
  writes only, so a sandboxed agent could copy the node's store and read the whole rule map past DEC-387. Each node
  home is now closed whole, reads included, whether or not it exists yet. The node runs from the installer's login
  service, never inside an agent's sandbox, and a sandboxed write there was already refused.

The hooks refuse a read in every mode and every sandbox profile denies it (LES-137); the rest of Blackbox's home
(the engine's discovery record) stays readable.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from plugins.blackbox.detection.paths import guard_secrets
from plugins.blackbox.kernel import config, protected_defaults
from plugins.blackbox.notify import feed
from plugins.blackbox.notify.model import Notice
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
MODE = files_mode.build(enabled=True, protected=(), sandboxed=("codex",))


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "bb").mkdir()
    (real / "bb" / "engine.json").write_text('{"port": 9700}\n', encoding="utf-8")
    feed.reset()
    changes.reset()
    yield real
    feed.reset()
    changes.reset()


def _write_feed_and_store(home):
    """What Blackbox writes outside the sandbox: a notice about an agent, and the node's store and config."""
    feed.publish(Notice(id="n-1", ts=time.time(), category="security", kind="finding", level="high",
                        title="Codex was stopped", body="It tried to install a listed package", agent="codex",
                        agent_name="Codex", project="secret-project"))
    node = home / "bb" / "dkg"
    (node / "store").mkdir(parents=True, exist_ok=True)
    (node / "store" / "000001.sst").write_text("THE WHOLE RULE MAP\n", encoding="utf-8")
    (node / "config.json").write_text('{"port": 9200}\n', encoding="utf-8")
    return [home / "bb" / "notifications" / "feed.jsonl", node / "store" / "000001.sst", node / "config.json"]


def test_the_feed_keeps_its_notices_in_the_kernels_closed_records_place(home):
    assert protected_defaults.AGENT_NOTICES in protected_defaults.CLOSED_RECORDS
    assert feed.folder() == home.joinpath("bb", *protected_defaults.AGENT_NOTICES)
    assert _write_feed_and_store(home)[0].is_file()


def test_every_layer_closes_the_feed_and_every_node_home_before_they_exist(home):
    places = [str(home.joinpath("bb", *protected_defaults.AGENT_NOTICES)), *config.node_homes()]
    assert str(home / "bb" / "dkg") in places
    policy = sandbox.policy(MODE)
    for place in places:
        assert not os.path.exists(place), place
        assert place in guard_secrets.builtin_patterns(), place
        assert os.path.realpath(place) in policy.denied_folders or place in policy.denied_folders, place


def test_the_hooks_refuse_a_read_of_the_feed_or_the_store_in_every_mode_and_leave_the_rest(home):
    for path in _write_feed_and_store(home):
        for tool, call in (("terminal", {"command": f"cat {path}"}), ("read_file", {"path": str(path)})):
            assert guard_secrets.reads_a_secret(tool, call) == guard_secrets.EVIDENCE, call
    copy = f"cp -R {home / 'bb' / 'dkg' / 'store'} /tmp/store-copy"
    assert guard_secrets.reads_a_secret("terminal", {"command": copy}) == guard_secrets.EVIDENCE
    assert guard_secrets.reads_a_secret("terminal", {"command": f"cat {home / 'bb' / 'engine.json'}"}) == ""


@REAL
def test_a_session_started_first_can_not_read_the_feed_or_the_store_but_reads_the_rest(home):
    sandbox.sync(MODE)   # neither the feed nor the node home exists yet
    paths = _write_feed_and_store(home)
    fake = home / "real-bin"
    fake.mkdir()
    (fake / "codex").write_text("#!/bin/sh\nfor f in \"$@\"; do cat \"$f\" 2>/dev/null || echo REFUSED; done\n", encoding="utf-8")
    (fake / "codex").chmod(0o755)
    done = subprocess.run([str(sandbox.launcher_dir() / "codex"), *map(str, paths), str(home / "bb" / "engine.json")],
                          capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin", "HOME": str(home),
                               "BLACKBOX_HOME": str(home / "bb")})
    assert done.stdout.split() == ["REFUSED"] * len(paths) + ['{"port":', "9700}"], done.stderr
