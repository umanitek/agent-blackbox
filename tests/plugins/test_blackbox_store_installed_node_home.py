"""The node home the installer records is Blackbox's own place for the hooks and the sandbox too.

Security finding (LOOP-002 cycle 13, DEPTH FIRST under map N1: the rule store's files and token at
the INSTALLED node home). ``scripts/blackbox-install.sh`` puts the node beside the install
(``<install root>/.dkg``) and records it as the config's ``dkg_home``; ``kernel.config.dkg_home()``
says to use that, the constant ``kernel.constants.blackbox_dkg_home()`` being only the fallback. The
hooks' own places (``detection/paths/guard_places``, ``guard_secrets``) and the sandbox's own places
(``shields.files.sandbox.policy``) read only the fallback and ``blackbox_home()``. So at the installed
node home an agent reads the node's ``auth.token`` (and with it writes the rule store through the
node's API) and writes the store's files and the node's ``config.json`` directly. Cycle 9's guard
(``test_blackbox_sandbox_node_token.py``) proved only the fallback path.

Contract: with ``dkg_home`` recorded as the installer does, the hooks give a finding for reading the
token and for writing the store, the rendered macOS never-list refuses both, and a real sandboxed
program is refused both while a project file stays writable (LES-165). Red on fcc7e81d31.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

import pytest

from plugins.blackbox import guard
from plugins.blackbox.kernel import config
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
_ENTRY = re.compile(r'\((subpath|literal|regex) (#?"(?:[^"\\]|\\.)*")\)')


@pytest.fixture
def node(tmp_path, monkeypatch):
    """A home laid out as the installer leaves it: the node in ``<install root>/.dkg``, recorded as ``dkg_home``."""
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / ".hermes" / "blackbox"))
    monkeypatch.delenv("BLACKBOX_DKG_HOME", raising=False)
    home = real / "agent-blackbox" / ".dkg"
    (real / ".hermes").mkdir()
    (real / ".hermes" / "config.yaml").write_text(f"plugins:\n  entries:\n    blackbox:\n      dkg_home: {home}\n", encoding="utf-8")
    (home / "oxigraph-data").mkdir(parents=True)
    (home / "auth.token").write_text("NODE-TOKEN\n", encoding="utf-8")
    (real / "project").mkdir()
    assert config.dkg_home() == home, "the fixture must reproduce the installer's recorded node home"
    changes.reset()
    yield home
    changes.reset()


def _policy():
    return sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))


def _refused(path: str, operation: str) -> bool:
    lines = macos_profile.render(_policy()).splitlines()
    never = "\n".join(lines[lines.index(macos_profile.NEVER_MARK):])
    for block in re.split(r"\n(?=\()", never):
        if not block.startswith("(deny") or operation not in block.split("\n")[0]:
            continue
        for kind, quoted in _ENTRY.findall(block):
            value = quoted.lstrip("#")[1:-1].replace('\\"', '"')
            if (kind == "literal" and value == path) or (kind == "subpath" and (path == value or path.startswith(value.rstrip("/") + "/"))) \
                    or (kind == "regex" and re.search(value, path)):
                return True
    return False


def test_the_hooks_see_a_read_of_the_installed_node_token(node):
    verdict = guard.tool_call_verdict("Read", {"file_path": str(node / "auth.token")}, cwd=str(node.parent.parent / "project"))
    assert verdict.get("findings"), f"reading the installed node's API token passed the hooks unseen: {verdict}"


def test_the_hooks_see_a_write_to_the_installed_store(node):
    verdict = guard.tool_call_verdict("Write", {"file_path": str(node / "oxigraph-data" / "000001.sst"), "content": "x"},
                                      cwd=str(node.parent.parent / "project"))
    assert verdict.get("findings"), f"writing the installed rule store's files passed the hooks unseen: {verdict}"


def test_the_sandbox_never_list_holds_the_installed_node_home(node):
    assert _refused(str(node / "auth.token"), "file-read*"), "the never-list leaves the installed node's token readable"
    assert _refused(str(node / "oxigraph-data" / "000001.sst"), "file-write*"), "the never-list leaves the installed store writable"


@REAL
def test_a_sandboxed_program_can_not_reach_the_installed_node(node):
    root = node.parent.parent
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    fake = root / "real-bin"
    fake.mkdir()
    (fake / "codex").write_text(
        "#!/bin/sh\n"
        f'echo x > "{root}/project/a" 2>/dev/null && echo WROTE-PROJECT || echo REFUSED\n'
        f'cat "{node}/auth.token" 2>/dev/null || echo REFUSED\n'
        f'echo x > "{node}/oxigraph-data/000001.sst" 2>/dev/null && echo WROTE-STORE || echo REFUSED\n', encoding="utf-8")
    (fake / "codex").chmod(0o755)
    done = subprocess.run([str(sandbox.launcher_dir() / "codex")], capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin", "HOME": str(root)})
    assert done.stdout.split() == ["WROTE-PROJECT", "REFUSED", "REFUSED"], f"through the sandbox: {done.stdout!r} {done.stderr!r}"
