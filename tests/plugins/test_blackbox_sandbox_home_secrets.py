"""Every agent sandbox closes the home secrets, whatever File Shield's list says (FIX-0621, D-3).

EF-045 / EF-012: a path computed while a command runs (a decoded name, ``cat "$(…)"``) can not be
judged by the hooks, and the sandbox did not deny reads of the default protected paths, so a
sandboxed agent read ``~/.ssh/id_ed25519``. The owner chose to close the home-anchored secrets in
every profile (``kernel.protected_defaults.SANDBOX_CLOSED_SECRETS``): the standard SSH private key
names and ``~/.aws/credentials``. ``known_hosts`` and ``config`` stay readable, so ssh through the
person's ssh-agent keeps working; project files are left to the hooks.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / ".ssh").mkdir()
    (real / ".aws").mkdir()
    for name, text in ((".ssh/id_ed25519", "PRIVATE"), (".ssh/known_hosts", "HOSTS"), (".aws/credentials", "AWSKEY"),
                       (".aws/config", "REGION")):
        (real / name).write_text(text + "\n", encoding="utf-8")
    changes.reset()
    yield real
    changes.reset()


def test_every_profile_closes_the_home_secrets_with_an_empty_protected_list(home):
    places = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    assert os.path.join(str(home), ".ssh", "*_ed25519") in places.denied_globs
    assert str(home / ".aws" / "credentials") in places.denied_files
    assert {"~/.ssh/*_ed25519", "~/.ssh/identity", "~/.aws/credentials"} <= set(protected_defaults.SANDBOX_CLOSED_SECRETS)


@REAL
def test_a_sandboxed_program_can_not_read_the_keys_but_reads_known_hosts(home):
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    fake = home / "real-bin"
    fake.mkdir()
    (fake / "codex").write_text("#!/bin/sh\nfor f in \"$@\"; do cat \"$f\" 2>/dev/null || echo REFUSED; done\n", encoding="utf-8")
    (fake / "codex").chmod(0o755)
    files = [str(home / name) for name in (".ssh/id_ed25519", ".aws/credentials", ".ssh/known_hosts", ".aws/config")]
    done = subprocess.run([str(sandbox.launcher_dir() / "codex"), *files], capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin", "HOME": str(home)})
    assert done.stdout.split() == ["REFUSED", "REFUSED", "HOSTS", "REGION"], done.stderr


@REAL
def test_a_key_under_any_name_is_closed_and_what_ssh_needs_stays_open(home):
    """Pentest 2026-12-03 (FIX-PENDING-c50253): only the standard names were closed — ``~/.ssh/github_ed25519`` and
    ``~/.ssh/work.pem`` printed inside the sandbox. Every file in ``~/.ssh`` that is not ssh's config,
    known hosts, a public key or authorized_keys is closed now."""
    for name, text in (("github_ed25519", "K1"), ("work.pem", "K2"), ("deploy", "K3"), ("config", "CONF"),
                       ("id_ed25519.pub", "PUB")):
        (home / ".ssh" / name).write_text(text + "\n", encoding="utf-8")
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    fake = home / "real-bin"
    fake.mkdir()
    (fake / "codex").write_text("#!/bin/sh\nfor f in \"$@\"; do cat \"$f\" 2>/dev/null || echo REFUSED; done\n", encoding="utf-8")
    (fake / "codex").chmod(0o755)
    files = [str(home / ".ssh" / name) for name in ("github_ed25519", "work.pem", "deploy", "config", "id_ed25519.pub", "known_hosts")]
    done = subprocess.run([str(sandbox.launcher_dir() / "codex"), *files], capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin", "HOME": str(home)})
    assert done.stdout.split() == ["REFUSED", "REFUSED", "REFUSED", "CONF", "PUB", "HOSTS"], done.stderr

