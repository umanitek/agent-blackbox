"""A dead network, a timeout or an interruption never turns a plugin off (FIX-1006).

A plugin can be the user's protection. These run the real ``pm.install.sync_venv`` (real uv, temp
homes) against a local package index that fails the way networks fail: each failure must fail the
update, publish nothing and leave the previous environment selected with the plugin on.
"""
from __future__ import annotations

import io
import os
import shutil
import signal
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from pm.environment import (
    PythonEnvironment, ResolutionConflict, _run_streaming, classify_uv_failure)
from pm.package import InstallError
from tests.pm._plugin_index import Install

pytest_plugins = ["tests.pm._plugin_index"]  # the `installed` fixture
pytestmark = pytest.mark.skipif(shutil.which("uv") is None, reason="uv not on PATH")


def _refused_update(install: Install, before: tuple) -> InstallError:
    with pytest.raises(InstallError) as caught:
        install.update()
    assert "turned no plugin off; the previous environment stays in use" in str(caught.value)
    assert install.state() == before
    assert install.plugins() == {"enabled": ["guard"]}
    assert install.environment_has("guard_dep")
    return caught.value


@pytest.mark.parametrize("mode", ["500", "403", "404", "sign-in page", "hang"])
def test_a_failed_download_fails_the_update_and_the_next_one_works(installed, mode):
    before = installed.state()
    installed.core_moves()
    installed.index.mode = mode
    _refused_update(installed, before)
    assert installed.index.asked.is_set(), "the index was really asked"

    installed.index.mode = "ok"
    installed.index.release.set()
    installed.update()
    assert installed.plugins() == {"enabled": ["guard"]}
    assert installed.state()[2] != before[2] and installed.environment_has("guard_dep")


def test_offline_with_no_index_at_all_fails_the_update(installed):
    before = installed.state()
    installed.core_moves()
    installed.index.server.shutdown()
    installed.index.server.server_close()
    _refused_update(installed, before)


def test_uv_told_to_stay_offline_is_no_version_conflict(installed, monkeypatch):
    """uv words an empty cache as "no solution found"; that proves nothing about the plugin."""
    before = installed.state()
    installed.core_moves()
    real_run = PythonEnvironment._run
    monkeypatch.setattr(PythonEnvironment, "_run", lambda self, args, **kwargs: real_run(
        self, [*args, "--offline"] if args[0] == "lock" or args[:2] == ["pip", "compile"] else args, **kwargs))
    _refused_update(installed, before)


def test_pms_own_deadline_fails_the_update(installed, monkeypatch):
    before = installed.state()
    installed.core_moves()
    installed.index.mode = "hang"
    monkeypatch.setenv("UV_HTTP_TIMEOUT", "50")
    monkeypatch.setattr("pm.environment.INDEX_CHECK_SECONDS", 1)
    real_lock = PythonEnvironment.lock
    monkeypatch.setattr(PythonEnvironment, "lock",
                        lambda self, source, *, upgrade_packages=(), timeout=0: real_lock(
                            self, source, upgrade_packages=upgrade_packages, timeout=1))
    assert "timed out" in str(_refused_update(installed, before))


@pytest.mark.skipif(sys.platform == "win32", reason="signals")
def test_a_killed_resolver_fails_the_update(installed):
    import psutil

    before = installed.state()
    installed.core_moves()
    installed.index.mode = "hang"

    def kill_the_resolver():
        assert installed.index.asked.wait(30)
        for child in psutil.Process().children(recursive=True):
            if child.name().startswith("uv"):
                child.send_signal(signal.SIGKILL)

    killer = threading.Thread(target=kill_the_resolver, daemon=True)
    killer.start()
    _refused_update(installed, before)
    killer.join(10)


def test_an_interrupt_leaves_the_previous_install(installed, monkeypatch):
    before = installed.state()
    installed.core_moves()
    real_run = PythonEnvironment._run

    def interrupted(self, args, **kwargs):
        if args[0] == "lock":
            raise KeyboardInterrupt
        return real_run(self, args, **kwargs)

    monkeypatch.setattr(PythonEnvironment, "_run", interrupted)
    with pytest.raises(KeyboardInterrupt):
        installed.update()
    assert installed.state() == before
    monkeypatch.setattr(PythonEnvironment, "_run", real_run)
    installed.update()
    assert installed.plugins() == {"enabled": ["guard"]}


@pytest.mark.skipif(sys.platform == "win32", reason="signals")
def test_an_update_killed_midway_leaves_the_previous_install(installed, tmp_path):
    """The whole updating process is gone (power cut, OOM): nothing it left behind turns a plugin off."""
    before = installed.state()
    installed.core_moves()
    installed.index.mode = "hang"
    script = textwrap.dedent(f"""
        from pathlib import Path
        import pytest
        from tests.pm import _plugin_index as shared
        with pytest.MonkeyPatch.context() as patch:
            shared.patch_install(patch, Path({str(tmp_path)!r}))
            patch.setenv("UV_HTTP_TIMEOUT", "50")
            from pm.install import sync_venv
            sync_venv(explicit=True, evict_incompatible_plugins=True)
    """)
    child = subprocess.Popen([sys.executable, "-c", script], cwd=Path(__file__).parents[2], start_new_session=True,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert installed.index.asked.wait(60)
    finally:
        os.killpg(child.pid, signal.SIGKILL)
        child.wait(10)
    assert installed.state() == before

    installed.index.mode = "ok"
    installed.index.release.set()
    installed.update()
    assert installed.plugins() == {"enabled": ["guard"]} and installed.environment_has("guard_dep")


def test_a_conflict_followed_by_a_dead_network_turns_nothing_off(installed, monkeypatch):
    """The trials that find the culprit need the index too: when it goes away there, the update ends."""
    installed.plugin("rival", "guard-dep==2.0")
    installed.enable("guard", "rival")
    installed.core_moves()
    before = installed.state()
    real_lock, locks = PythonEnvironment.lock, []

    def lock(self, source, **kwargs):
        locks.append(source)
        if len(locks) > 1:
            installed.index.mode = "500"
            raise InstallError("venv", "Failed to fetch")
        return real_lock(self, source, **kwargs)

    monkeypatch.setattr(PythonEnvironment, "lock", lock)
    with pytest.raises(InstallError, match="turned no plugin off"):
        installed.update()
    assert installed.state() == before


@pytest.mark.parametrize("code, output, conflict", [
    (1, "× No solution found when resolving dependencies:\n  ╰─▶ Because a==1 depends on b==2 and c==1 depends on\n"
        "      b==1, we can conclude that a==1 and c==1 are incompatible.", True),
    (1, "× No solution found:\n ╰─▶ Because only dep<=5 is available and x depends on dep>=9, …", True),
    (1, "× No solution found:\n ╰─▶ Because there is no version of dep==9.9 and x depends on dep==9.9, …", False),
    # uv wraps its report, so the words that give the index away can sit on two lines.
    (1, "× No solution found:\n  ╰─▶ Because dep was not found in the package\n      registry and x depends on dep", False),
    (1, "× No solution found for split:\n  │ Because dep was not found in\n  │ the cache and x depends on dep", False),
    (1, "× No solution found:\n ╰─▶ Because there are no versions of dep and x depends on dep", False),
    (-9, "× No solution found when resolving dependencies:", False),
])
def test_only_an_answered_index_proves_a_conflict(code, output, conflict):
    assert isinstance(classify_uv_failure("lock", code, output), ResolutionConflict) is conflict


def test_a_long_report_keeps_the_words_that_give_the_index_away(tmp_path):
    """A streamed run keeps only the output's tail; the cause printed before it must still count."""
    body = "print('× No solution found: Because dep was not found in the package registry'); print('x ' * 4000); raise SystemExit(1)"
    result = _run_streaming([sys.executable, "-c", body], cwd=tmp_path, env=dict(os.environ), timeout=30,
                            output=io.StringIO())
    assert not isinstance(classify_uv_failure("lock", result.returncode, result.stderr), ResolutionConflict)
