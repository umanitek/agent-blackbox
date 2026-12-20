"""DRIFT (LES-137): every home secret the kernel closes to every agent sandbox is hidden by the Linux
policy (DOM-006 N8). The ONE list is ``kernel.protected_defaults.sandbox_closed_secrets`` (SSH keys,
``~/.aws/credentials``, and the developer tokens and shell histories the engine lead is adding there).
This test reads the list itself, so an entry added later is held to the Linux sandbox at once: a
present file becomes ``hide-file``, a pattern ``hide-glob``.
"""

from __future__ import annotations

import fnmatch

import pytest

from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.platform.linux import profile


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    for entry in protected_defaults.SANDBOX_CLOSED_SECRETS:   # a file for each, a sample name for each pattern
        path = real / entry.replace("~/", "", 1).replace("*", "sample")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x\n", encoding="utf-8")
    changes.reset()
    yield real
    changes.reset()


def test_every_closed_secret_is_hidden_by_the_linux_policy(home):
    places = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    lines = profile.render(places, home=str(home), runtime="/run/user/1000").splitlines()
    files = {line.split(" ", 1)[1] for line in lines if line.startswith("hide-file ")}
    globs = [line.split(" ", 1)[1] for line in lines if line.startswith("hide-glob ")]
    missing = []
    for entry in protected_defaults.sandbox_closed_secrets(str(home)):
        path = entry.replace("~", str(home), 1)
        sample = path.replace("*", "sample")
        if path not in files and sample not in files and not any(fnmatch.fnmatchcase(sample, glob) for glob in globs):
            missing.append(entry)
    assert missing == [], f"closed secrets readable inside the Linux sandbox: {missing}"
